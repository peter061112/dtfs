//! Exclusive mount claims (DTF1 opcode 33) server-side state machine.
//!
//! This is a single-authority in-memory lease, not an election protocol: no
//! quorum, no persistence, first claim wins after a restart. Claims live and
//! die with the mount lease (120 s, renewed by HEARTBEAT and ordinary RPCs).
//!
//! Expired claims leave a tombstone recording the lapsed root and epoch. A
//! holder that comes back with a valid token after a freeze/black-hole is
//! **revived** rather than fenced (W7 resurrect-not-fence): the re-claim
//! takes a fresh, strictly newer epoch, keeps the data, and clears the
//! tombstone so the TTL sweeper has one entry less to age out. The fence is
//! reserved for a genuine second party: a live claim on an intersecting
//! root still answers EBUSY. Tombstones only age out (after
//! [`TOMBSTONE_TTL_SECONDS`]) for mount ids that never return.
//!
//! Claim epochs are strictly increasing across server restarts: see
//! [`Registry::next_epoch`]. Clients compare epochs, so a restarted server must
//! never hand out a lower epoch than a previous process did.
use dtfs_core::{fs::Fs, Error, Result};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub const LEASE_SECONDS: u64 = 120;
/// Tombstones expire after 4 lease periods; stale-mount revival is bounded.
pub const TOMBSTONE_TTL_SECONDS: u64 = 4 * LEASE_SECONDS;
/// Request flag (request header `flags` bit 0).
pub const EXCLUSIVE: u32 = 1 << 0;
/// Reply `granted_flags` bit 0.
pub const GRANTED_EXCLUSIVE: u32 = 1 << 0;
const MAX_TOMBSTONES: usize = 4096;
const MAX_ANCESTRY_DEPTH: usize = 4096;
/// Low bits of an epoch used for same-millisecond grants.
const EPOCH_COUNTER_BITS: u32 = 10;

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Enforcement {
    /// Claim opcode answers ENOSYS; clients fall back to shared mounts.
    Off,
    /// Claims exclude each other, but unclaimed legacy clients are not blocked.
    Advisory,
    /// Unclaimed clients mutating inside a claimed subtree get EACCES.
    Strict,
}

impl Enforcement {
    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "off" => Ok(Self::Off),
            "advisory" => Ok(Self::Advisory),
            "strict" => Ok(Self::Strict),
            _ => Err(Error::new(
                libc::EINVAL,
                "exclusive_enforcement must be \"off\", \"advisory\" or \"strict\"",
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Advisory => "advisory",
            Self::Strict => "strict",
        }
    }
}

/// Root ancestry oracle. Production uses [`Fs`]; tests use an in-memory tree.
pub trait Ancestry {
    fn is_ancestor(&self, ancestor: u64, descendant: u64) -> bool;
    /// True when `ino` is the filesystem root.
    fn is_root(&self, ino: u64) -> bool;
    /// Return the direct parent inode of `ino`, or `None` when `ino` is the
    /// root, unattached (`parent == 0`), self-parented, or absent.
    ///
    /// Default implementations that do not override `parent_of` leave
    /// [`Self::supports_parent_walk`] as `false`, so callers fall back to
    /// [`Self::is_ancestor`] without breaking existing mocks.
    fn parent_of(&self, _ino: u64) -> Option<u64> {
        None
    }
    /// True when [`Self::parent_of`] walks the exact parent chain consistent
    /// with [`Self::is_ancestor`], enabling O(depth) root-indexed lookups.
    fn supports_parent_walk(&self) -> bool {
        false
    }
}

impl Ancestry for Fs {
    fn is_ancestor(&self, ancestor: u64, descendant: u64) -> bool {
        if ancestor == descendant {
            return true;
        }
        let mut at = descendant;
        for _ in 0..MAX_ANCESTRY_DEPTH {
            let Ok(node) = self.inode(at) else {
                return false;
            };
            if node.parent == 0 || node.parent == at {
                return false;
            }
            at = node.parent;
            if at == ancestor {
                return true;
            }
        }
        false
    }

    fn is_root(&self, ino: u64) -> bool {
        self.tree().root == ino
    }

    fn parent_of(&self, ino: u64) -> Option<u64> {
        let node = self.inode(ino).ok()?;
        if node.parent == 0 || node.parent == ino {
            None
        } else {
            Some(node.parent)
        }
    }

    fn supports_parent_walk(&self) -> bool {
        true
    }
}

/// Read-only view of one held claim (diagnostics / claim_status).
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct ClaimInfo {
    pub uid: u32,
    pub mount: u64,
    pub root: u64,
    pub epoch: u64,
    pub granted_flags: u32,
    pub age_ms: u64,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct Grant {
    pub epoch: u64,
    pub lease_secs: u32,
    pub granted_flags: u32,
}

#[derive(Debug)]
struct Claim {
    root: u64,
    epoch: u64,
    granted_flags: u32,
    last_seen: Instant,
}

#[derive(Debug)]
struct Tombstone {
    root: u64,
    epoch: u64,
    at: Instant,
}

pub struct Registry {
    enforcement: Enforcement,
    /// User ruling 2026-11-11: exclusive root claims are denied unless the
    /// server explicitly opts in (`claim_root_allow`). Subtree claims are
    /// unaffected.
    allow_root: bool,
    lease: Duration,
    claims: BTreeMap<(u32, u64), Claim>,
    /// Secondary root-inode index mapping `claim.root -> (uid, mount)`.
    /// Valid exclusive claims cannot intersect, so each claimed root maps to
    /// a single unique holder, turning `enforce_strict` from O(M * T * depth)
    /// into O(T * depth) under exclusive `fs.lock()`.
    claims_by_root: HashMap<u64, (u32, u64)>,
    tombstones: BTreeMap<(u32, u64), Tombstone>,
    /// Conservative lower bound on the earliest active claim expiry (`None`
    /// when `claims` is empty). Avoids O(M) scans in lazy `expire()` calls
    /// while preserving exact expiry semantics.
    earliest_claim_expiry: Option<Instant>,
    /// Conservative lower bound on the earliest tombstone expiry (`None` when
    /// `tombstones` is empty). Avoids scanning all tombstones on every `grant`.
    earliest_tombstone_expiry: Option<Instant>,
    last_epoch: u64,
}

impl Registry {
    pub fn new(enforcement: Enforcement) -> Self {
        Self {
            enforcement,
            allow_root: false,
            lease: Duration::from_secs(LEASE_SECONDS),
            claims: BTreeMap::new(),
            claims_by_root: HashMap::new(),
            tombstones: BTreeMap::new(),
            earliest_claim_expiry: None,
            earliest_tombstone_expiry: None,
            last_epoch: 0,
        }
    }

    /// Config `claim_root_allow`; defaults to false (root claims rejected).
    pub fn set_allow_root(&mut self, allow: bool) {
        self.allow_root = allow;
    }

    pub fn enforcement(&self) -> Enforcement {
        self.enforcement
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.claims.len()
    }

    pub fn is_empty(&self) -> bool {
        self.claims.is_empty()
    }

    #[cfg(test)]
    pub fn holds(&self, uid: u32, mount: u64) -> bool {
        self.claims.contains_key(&(uid, mount))
    }

    /// Active claim epoch held by `(uid, mount)`, used by `JOURNAL(42)` v2
    /// frame-generation validation (`dts_journal_frame_begin` parity).
    pub fn active_epoch(&self, uid: u32, mount: u64) -> Option<u64> {
        self.claims.get(&(uid, mount)).map(|claim| claim.epoch)
    }

    /// Snapshot all currently claimed root inodes so cold-page callers can
    /// pre-fault ancestor chains before ancestry intersection checks.
    pub fn active_roots(&self) -> Vec<u64> {
        self.claims_by_root.keys().copied().collect()
    }

    /// Claim epochs are strictly increasing across server restarts. The high
    /// bits come from unix milliseconds and the low [`EPOCH_COUNTER_BITS`]
    /// absorb same-millisecond grants; `max(last_epoch + 1)` keeps the local
    /// sequence monotonic even if the wall clock steps backwards. A restarted
    /// process therefore always hands out epochs greater than a previous
    /// process's grants (wall time advanced by at least one millisecond).
    fn next_epoch(&mut self) -> u64 {
        let wall = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let epoch = (wall << EPOCH_COUNTER_BITS).max(self.last_epoch.saturating_add(1));
        self.last_epoch = epoch;
        epoch
    }

    /// Reclaim expired claims into tombstones. Tombstones record the expired
    /// root and age out after [`TOMBSTONE_TTL_SECONDS`]; the map is also
    /// bounded, evicting the oldest entries first.
    pub fn expire(&mut self, now: Instant) -> usize {
        self.expire_verbose(now).len()
    }

    /// Expire leases and report exactly which holders were reclaimed. The
    /// dedicated sweeper thread logs this; `grant` also uses it lazily so a
    /// new claimant never sees a lease older than the TTL.
    pub fn expire_verbose(&mut self, now: Instant) -> Vec<ClaimInfo> {
        let ttl = Duration::from_secs(TOMBSTONE_TTL_SECONDS);
        if !self.tombstones.is_empty()
            && self
                .earliest_tombstone_expiry
                .is_none_or(|earliest| now > earliest)
        {
            self.tombstones
                .retain(|_, tombstone| now.saturating_duration_since(tombstone.at) <= ttl);
            self.earliest_tombstone_expiry = self
                .tombstones
                .values()
                .map(|tombstone| tombstone.at + ttl)
                .min();
        }
        if self.claims.is_empty()
            || self
                .earliest_claim_expiry
                .is_some_and(|earliest| now <= earliest)
        {
            return Vec::new();
        }
        let expired: Vec<((u32, u64), ClaimInfo)> = self
            .claims
            .iter()
            .filter(|(_, claim)| now.saturating_duration_since(claim.last_seen) > self.lease)
            .map(|(key, claim)| {
                (
                    *key,
                    ClaimInfo {
                        uid: key.0,
                        mount: key.1,
                        root: claim.root,
                        epoch: claim.epoch,
                        granted_flags: claim.granted_flags,
                        age_ms: now.saturating_duration_since(claim.last_seen).as_millis() as u64,
                    },
                )
            })
            .collect();
        for (key, info) in &expired {
            self.claims.remove(key);
            if self.claims_by_root.get(&info.root) == Some(key) {
                self.claims_by_root.remove(&info.root);
            }
            self.tombstones.insert(
                *key,
                Tombstone {
                    root: info.root,
                    epoch: info.epoch,
                    at: now,
                },
            );
            let tombstone_exp = now + ttl;
            self.earliest_tombstone_expiry = Some(match self.earliest_tombstone_expiry {
                Some(prev) => prev.min(tombstone_exp),
                None => tombstone_exp,
            });
        }
        self.earliest_claim_expiry = self
            .claims
            .values()
            .map(|claim| claim.last_seen + self.lease)
            .min();
        if self.tombstones.len() > MAX_TOMBSTONES {
            while self.tombstones.len() > MAX_TOMBSTONES {
                let oldest = self
                    .tombstones
                    .iter()
                    .min_by_key(|(_, tombstone)| tombstone.at)
                    .map(|(key, _)| *key);
                match oldest {
                    Some(key) => {
                        self.tombstones.remove(&key);
                    }
                    None => break,
                }
            }
            self.earliest_tombstone_expiry = self
                .tombstones
                .values()
                .map(|tombstone| tombstone.at + ttl)
                .min();
        }
        expired.into_iter().map(|(_, info)| info).collect()
    }

    pub fn snapshot(&self, now: Instant) -> Vec<ClaimInfo> {
        self.claims
            .iter()
            .map(|(key, claim)| ClaimInfo {
                uid: key.0,
                mount: key.1,
                root: claim.root,
                epoch: claim.epoch,
                granted_flags: claim.granted_flags,
                age_ms: now.saturating_duration_since(claim.last_seen).as_millis() as u64,
            })
            .collect()
    }

    pub fn tombstone_count(&self) -> usize {
        self.tombstones.len()
    }

    pub fn lease_seconds(&self) -> u32 {
        self.lease.as_secs() as u32
    }

    /// Renew a live claim, including a non-intersecting claim granted after a
    /// previous tombstone for the same mount id.
    pub fn touch(&mut self, uid: u32, mount: u64, now: Instant) {
        if let Some(claim) = self.claims.get_mut(&(uid, mount)) {
            claim.last_seen = now;
            let exp = now + self.lease;
            self.earliest_claim_expiry = Some(match self.earliest_claim_expiry {
                Some(prev) => prev.min(exp),
                None => exp,
            });
        }
    }

    /// Clean ENDMOUNT: drop the claim without a tombstone; a fresh mount with
    /// a new id (or even this id after a clean unmount) may claim again.
    pub fn release(&mut self, uid: u32, mount: u64) {
        let key = (uid, mount);
        if let Some(removed) = self.claims.remove(&key) {
            if self.claims_by_root.get(&removed.root) == Some(&key) {
                self.claims_by_root.remove(&removed.root);
            }
            if self.claims.is_empty() {
                self.earliest_claim_expiry = None;
            }
        }
    }

    /// Explicit release request: idempotent when no claim is held, but a held
    /// claim must name the same root; a mismatch keeps the claim in place.
    pub fn release_root(&mut self, uid: u32, mount: u64, root: u64) -> Result<()> {
        let key = (uid, mount);
        if let Some(claim) = self.claims.get(&key) {
            if claim.root != root {
                return Err(Error::new(
                    libc::EINVAL,
                    "released root does not match the held claim",
                ));
            }
            self.claims.remove(&key);
            if self.claims_by_root.get(&root) == Some(&key) {
                self.claims_by_root.remove(&root);
            }
            if self.claims.is_empty() {
                self.earliest_claim_expiry = None;
            }
        }
        Ok(())
    }

    pub fn grant<A: Ancestry>(
        &mut self,
        ancestry: &A,
        uid: u32,
        mount: u64,
        root: u64,
        flags: u32,
        now: Instant,
    ) -> Result<Grant> {
        self.expire(now);
        if self.enforcement == Enforcement::Off {
            return Err(Error::new(libc::ENOSYS, "exclusive claims disabled"));
        }
        if flags & !EXCLUSIVE != 0 || flags & EXCLUSIVE == 0 {
            return Err(Error::new(libc::EINVAL, "claim flags"));
        }
        // W7 resurrect-not-fence: the tombstone records that this mount id's
        // lease lapsed (frozen client, black-holed link), not that a second
        // party owns the claim.  A returning holder presents the same
        // (uid, mount_id); the live intersection checks further down are the
        // real conflict gate.
        //
        // A resume on the tombstoned root keeps the old epoch: the server
        // preserved the whole generation (namespace, inode numbers, dedup
        // state), so the client must observe NO generation move -- moving it
        // would make a frozen client purge its own staged/writeback state
        // (kernel/dtfs.c epoch sweep) even though the server kept every byte.
        // A different root is a new incarnation of the mount id (or a
        // takeover of a dead id) and takes a fresh epoch below.
        let lapsed = self
            .tombstones
            .get(&(uid, mount))
            .map(|tombstone| (tombstone.root, tombstone.epoch));
        // User ruling 2026-11-11: a direct exclusive claim on the filesystem
        // root is denied unless `claim_root_allow` is explicitly enabled.
        if !self.allow_root && ancestry.is_root(root) {
            return Err(Error::new(
                libc::EPERM,
                "root claim requires claim_root_allow",
            ));
        }
        if let Some(existing) = self.claims.get_mut(&(uid, mount)) {
            if existing.root == root {
                existing.last_seen = now;
                let exp = now + self.lease;
                self.earliest_claim_expiry = Some(match self.earliest_claim_expiry {
                    Some(prev) => prev.min(exp),
                    None => exp,
                });
                return Ok(Grant {
                    epoch: existing.epoch,
                    lease_secs: self.lease.as_secs() as u32,
                    granted_flags: existing.granted_flags,
                });
            }
            return Err(Error::new(
                libc::EBUSY,
                format!(
                    "mount already holds a claim on another root (root={} epoch={})",
                    existing.root, existing.epoch
                ),
            ));
        }
        if ancestry.supports_parent_walk() {
            // O(depth) upward check for any existing claim covering `root`.
            let mut at = root;
            for step in 0..=MAX_ANCESTRY_DEPTH {
                if let Some(holder_key) = self.claims_by_root.get(&at) {
                    if let Some(other) = self.claims.get(holder_key) {
                        return Err(Error::new(
                            libc::EBUSY,
                            format!(
                                "claim root intersects existing claim (holder uid={} mount={} root={} epoch={} age_ms={})",
                                holder_key.0,
                                holder_key.1,
                                other.root,
                                other.epoch,
                                now.saturating_duration_since(other.last_seen).as_millis(),
                            ),
                        ));
                    }
                }
                if step == MAX_ANCESTRY_DEPTH {
                    break;
                }
                let Some(parent) = ancestry.parent_of(at) else {
                    break;
                };
                at = parent;
            }
            // Check whether any existing claim lives strictly below `root`.
            for (key, other) in &self.claims {
                if ancestry.is_ancestor(root, other.root) {
                    return Err(Error::new(
                        libc::EBUSY,
                        format!(
                            "claim root intersects existing claim (holder uid={} mount={} root={} epoch={} age_ms={})",
                            key.0,
                            key.1,
                            other.root,
                            other.epoch,
                            now.saturating_duration_since(other.last_seen).as_millis(),
                        ),
                    ));
                }
            }
        } else {
            for (key, other) in &self.claims {
                if ancestry.is_ancestor(root, other.root) || ancestry.is_ancestor(other.root, root)
                {
                    return Err(Error::new(
                        libc::EBUSY,
                        format!(
                            "claim root intersects existing claim (holder uid={} mount={} root={} epoch={} age_ms={})",
                            key.0,
                            key.1,
                            other.root,
                            other.epoch,
                            now.saturating_duration_since(other.last_seen).as_millis(),
                        ),
                    ));
                }
            }
        }
        let epoch = match lapsed {
            Some((old_root, old_epoch)) if old_root == root => old_epoch,
            _ => self.next_epoch(),
        };
        let granted_flags = if flags & EXCLUSIVE != 0 {
            GRANTED_EXCLUSIVE
        } else {
            0
        };
        self.claims.insert(
            (uid, mount),
            Claim {
                root,
                epoch,
                granted_flags,
                last_seen: now,
            },
        );
        self.claims_by_root.insert(root, (uid, mount));
        let exp = now + self.lease;
        self.earliest_claim_expiry = Some(match self.earliest_claim_expiry {
            Some(prev) => prev.min(exp),
            None => exp,
        });
        if let Some((old_root, old_epoch)) = lapsed {
            self.tombstones.remove(&(uid, mount));
            if self.tombstones.is_empty() {
                self.earliest_tombstone_expiry = None;
            }
            eprintln!(
                "dtfs claim resurrected: uid={} mount={} root={} old_root={} epoch_old={} epoch={} generation={}",
                uid,
                mount,
                root,
                old_root,
                old_epoch,
                epoch,
                if old_epoch == epoch { "kept" } else { "bumped" }
            );
        }
        Ok(Grant {
            epoch,
            lease_secs: self.lease.as_secs() as u32,
            granted_flags,
        })
    }

    /// True when another mount's claim lives strictly below `ancestor`.
    /// Used for bucket-wide mutations (S3 `POST ?delete`) that name no single
    /// object path, so per-target ancestry checks cannot see the conflict.
    pub fn strict_conflict_under<A: Ancestry>(
        &self,
        ancestry: &A,
        uid: u32,
        mount: u64,
        ancestor: u64,
    ) -> bool {
        self.enforcement == Enforcement::Strict
            && self.claims.iter().any(|(key, claim)| {
                *key != (uid, mount) && ancestry.is_ancestor(ancestor, claim.root)
            })
    }

    /// Strict-mode gate for mutating opcodes. The caller holds the `Fs` lock;
    /// lock order is always `fs -> claims`, never the reverse.
    ///
    /// A mount may mutate its own claimed subtree; every other claim wins over
    /// it (valid grants cannot intersect, so a target inside another claim is
    /// always a violation).
    pub fn enforce_strict<A: Ancestry>(
        &self,
        ancestry: &A,
        uid: u32,
        mount: u64,
        targets: &[u64],
    ) -> Result<()> {
        if self.enforcement != Enforcement::Strict || self.claims.is_empty() || targets.is_empty() {
            return Ok(());
        }
        let caller = (uid, mount);
        if ancestry.supports_parent_walk() {
            if targets.len() == 1 {
                let mut at = targets[0];
                for step in 0..=MAX_ANCESTRY_DEPTH {
                    if self
                        .claims_by_root
                        .get(&at)
                        .is_some_and(|&holder| holder != caller)
                    {
                        return Err(Error::new(
                            libc::EACCES,
                            "exclusive claim covers mutation target",
                        ));
                    }
                    if step == MAX_ANCESTRY_DEPTH {
                        break;
                    }
                    let Some(parent) = ancestry.parent_of(at) else {
                        break;
                    };
                    at = parent;
                }
                return Ok(());
            }
            // Deduplicate visited ancestors across targets (e.g. 512 writes in
            // a single commit-batch sharing parent dirs) so the batch walks up
            // to `/` at most once per distinct directory instead of O(M * T * depth).
            let mut cleared = HashSet::with_capacity(targets.len().min(64));
            for &target in targets {
                let mut at = target;
                for step in 0..=MAX_ANCESTRY_DEPTH {
                    if !cleared.insert(at) {
                        break;
                    }
                    if self
                        .claims_by_root
                        .get(&at)
                        .is_some_and(|&holder| holder != caller)
                    {
                        return Err(Error::new(
                            libc::EACCES,
                            "exclusive claim covers mutation target",
                        ));
                    }
                    if step == MAX_ANCESTRY_DEPTH {
                        break;
                    }
                    let Some(parent) = ancestry.parent_of(at) else {
                        break;
                    };
                    at = parent;
                }
            }
            return Ok(());
        }
        for (key, claim) in &self.claims {
            if *key == caller {
                continue;
            }
            for target in targets {
                if ancestry.is_ancestor(claim.root, *target) {
                    return Err(Error::new(
                        libc::EACCES,
                        "exclusive claim covers mutation target",
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Reclaim expired claim leases, logging each holder that was reaped. Called
/// every second by a dedicated sweeper thread (independent of the checkpoint
/// thread) and from mount-lease expiry, so a dead holder cannot keep a claim
/// alive past its TTL even if another subsystem stalls.
pub(crate) fn reclaim_expired_claims(state: &super::State) -> Result<usize> {
    let now = Instant::now();
    let expired = super::lock(&state.claims)?.expire_verbose(now);
    for claim in &expired {
        eprintln!(
            "dtfs claim expired: uid={} mount={} root={} epoch={} age_ms={} (tombstoned {TOMBSTONE_TTL_SECONDS}s)",
            claim.uid, claim.mount, claim.root, claim.epoch, claim.age_ms
        );
    }
    // A3-26: reclaim the gRPC-plane handles leased to the lapsed mounts (the
    // native plane reclaims handles at mount-lease expiry; without this a
    // crashed daemon's handles pin the global table until server restart).
    let mounts: std::collections::BTreeSet<u64> = expired
        .iter()
        .map(|claim| claim.mount)
        .filter(|mount| *mount != 0)
        .collect();
    if !mounts.is_empty() {
        match super::reap_grpc_handles(state, &mounts) {
            Ok(closed) if closed > 0 => {
                eprintln!("dtfs gRPC handle reclaim: closed={closed} mounts={mounts:?}");
            }
            Ok(_) => {}
            Err(error) => eprintln!(
                "dtfs gRPC handle reclaim failed errno={} detail={}",
                error.code, error.message
            ),
        }
    }
    Ok(expired.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// node -> parent map; root 1 has parent 0.
    struct Map(BTreeMap<u64, u64>);

    impl Map {
        fn new(edges: &[(u64, u64)]) -> Self {
            Self(edges.iter().copied().collect())
        }
    }

    impl Ancestry for Map {
        fn is_ancestor(&self, ancestor: u64, descendant: u64) -> bool {
            let mut at = descendant;
            for _ in 0..16 {
                if at == ancestor {
                    return true;
                }
                match self.0.get(&at) {
                    Some(&parent) if parent != 0 && parent != at => at = parent,
                    _ => return false,
                }
            }
            false
        }

        fn is_root(&self, ino: u64) -> bool {
            self.0.get(&ino) == Some(&0)
        }

        fn parent_of(&self, ino: u64) -> Option<u64> {
            match self.0.get(&ino) {
                Some(&parent) if parent != 0 && parent != ino => Some(parent),
                _ => None,
            }
        }

        fn supports_parent_walk(&self) -> bool {
            true
        }
    }

    fn tree() -> Map {
        //  1
        //  ├─10
        //  │  ├─11
        //  │  └─12
        //  └─20
        //     └─21
        Map::new(&[(1, 0), (10, 1), (11, 10), (12, 10), (20, 1), (21, 20)])
    }

    fn registry(enforcement: Enforcement) -> Registry {
        // State-machine tests exercise intersection/lease semantics; the root
        // gate has its own tests and defaults stay deny in production.
        let mut registry = Registry::new(enforcement);
        registry.set_allow_root(true);
        registry
    }

    #[test]
    fn intersecting_roots_conflict_in_both_directions() {
        let tree = tree();
        let now = Instant::now();
        let mut registry = registry(Enforcement::Advisory);
        let grant = registry.grant(&tree, 1000, 7, 10, EXCLUSIVE, now).unwrap();
        assert_eq!(grant.granted_flags, GRANTED_EXCLUSIVE);
        // Same root under another mount.
        assert_eq!(
            registry
                .grant(&tree, 1000, 8, 10, EXCLUSIVE, now)
                .unwrap_err()
                .code,
            libc::EBUSY
        );
        // Descendant root.
        assert_eq!(
            registry
                .grant(&tree, 1001, 9, 11, EXCLUSIVE, now)
                .unwrap_err()
                .code,
            libc::EBUSY
        );
        // Ancestor root.
        assert_eq!(
            registry
                .grant(&tree, 1001, 10, 1, EXCLUSIVE, now)
                .unwrap_err()
                .code,
            libc::EBUSY
        );
        // Unrelated root is granted with a fresh epoch.
        let other = registry.grant(&tree, 1001, 11, 20, EXCLUSIVE, now).unwrap();
        assert!(other.epoch > grant.epoch);
        assert_eq!(registry.len(), 2);
    }

    #[test]
    fn repeated_claim_by_same_mount_is_idempotent() {
        let tree = tree();
        let now = Instant::now();
        let mut registry = registry(Enforcement::Advisory);
        let first = registry.grant(&tree, 1000, 7, 10, EXCLUSIVE, now).unwrap();
        let again = registry
            .grant(&tree, 1000, 7, 10, EXCLUSIVE, now + Duration::from_secs(1))
            .unwrap();
        assert_eq!(first.epoch, again.epoch);
        assert_eq!(first, again);
        // A mount cannot hold claims on two roots.
        assert_eq!(
            registry
                .grant(&tree, 1000, 7, 20, EXCLUSIVE, now)
                .unwrap_err()
                .code,
            libc::EBUSY
        );
        assert_eq!(
            registry
                .grant(&tree, 1000, 7, 10, 0b10, now)
                .unwrap_err()
                .code,
            libc::EINVAL
        );
        assert_eq!(
            registry.grant(&tree, 1000, 7, 10, 0, now).unwrap_err().code,
            libc::EINVAL
        );
    }

    #[test]
    fn expiry_revives_the_returning_mount_and_keeps_the_generation() {
        let tree = tree();
        let now = Instant::now();
        let mut registry = registry(Enforcement::Advisory);
        let first = registry.grant(&tree, 1000, 7, 10, EXCLUSIVE, now).unwrap();
        let again = registry
            .grant(
                &tree,
                1000,
                7,
                10,
                EXCLUSIVE,
                now + Duration::from_secs(100),
            )
            .unwrap();
        assert_eq!(again, first);
        let expired_at = now + Duration::from_secs(100 + LEASE_SECONDS + 1);
        assert_eq!(registry.expire(expired_at), 1);
        assert!(registry.is_empty());
        assert_eq!(registry.tombstone_count(), 1);
        // W7 resurrect-not-fence: the same holder coming back after the lease
        // lapsed revives the mount id on the same root.  The server preserved
        // the whole generation, so the epoch is unchanged (a move would make
        // a frozen client purge its staged state).  The tombstone is cleared
        // for the TTL sweeper.
        let revived = registry
            .grant(&tree, 1000, 7, 10, EXCLUSIVE, expired_at)
            .unwrap();
        assert_eq!(revived.epoch, first.epoch);
        assert_eq!(revived.granted_flags, GRANTED_EXCLUSIVE);
        assert!(registry.holds(1000, 7));
        assert_eq!(registry.tombstone_count(), 0);
        // A different mount id on the same root is a real second party and
        // stays fenced while the revived claim is live.
        assert_eq!(
            registry
                .grant(&tree, 1000, 8, 10, EXCLUSIVE, expired_at)
                .unwrap_err()
                .code,
            libc::EBUSY
        );
    }

    #[test]
    fn resurrect_on_a_new_root_bumps_the_generation() {
        let tree = tree();
        let now = Instant::now();
        let mut registry = registry(Enforcement::Advisory);
        let first = registry.grant(&tree, 1000, 7, 10, EXCLUSIVE, now).unwrap();
        let expired_at = now + Duration::from_secs(LEASE_SECONDS + 1);
        registry.expire(expired_at);
        assert_eq!(registry.tombstone_count(), 1);
        // The dead mount id comes back on an unrelated root: that is a new
        // incarnation, so the generation is bumped and the tombstone cleared.
        let reborn = registry
            .grant(&tree, 1000, 7, 20, EXCLUSIVE, expired_at)
            .unwrap();
        assert!(reborn.epoch > first.epoch);
        assert_eq!(registry.tombstone_count(), 0);
    }

    #[test]
    fn touch_renews_the_lease_and_release_clears_without_tombstone() {
        let tree = tree();
        let now = Instant::now();
        let mut registry = registry(Enforcement::Advisory);
        registry.grant(&tree, 1000, 7, 10, EXCLUSIVE, now).unwrap();
        let touch_at = now + Duration::from_secs(100);
        registry.touch(1000, 7, touch_at);
        // 200 s after the grant but 100 s after the touch: still alive.
        assert_eq!(registry.expire(touch_at + Duration::from_secs(100)), 0);
        assert!(registry.holds(1000, 7));
        // A tombstoned mount ignores touch.
        registry.release(1000, 7);
        assert!(!registry.holds(1000, 7));
        assert!(registry.grant(&tree, 1000, 8, 10, EXCLUSIVE, now).is_ok());
    }

    #[test]
    fn enforcement_off_reports_unsupported() {
        let tree = tree();
        let now = Instant::now();
        let mut registry = registry(Enforcement::Off);
        assert_eq!(
            registry
                .grant(&tree, 1000, 7, 10, EXCLUSIVE, now)
                .unwrap_err()
                .code,
            libc::ENOSYS
        );
        assert!(registry.is_empty());
        assert_eq!(Enforcement::parse("off").unwrap(), Enforcement::Off);
        assert_eq!(
            Enforcement::parse("advisory").unwrap(),
            Enforcement::Advisory
        );
        assert_eq!(Enforcement::parse("strict").unwrap(), Enforcement::Strict);
        assert_eq!(Enforcement::parse("On").unwrap_err().code, libc::EINVAL);
    }

    #[test]
    fn strict_blocks_unclaimed_clients_inside_a_claimed_subtree() {
        let tree = tree();
        let now = Instant::now();
        let mut registry = registry(Enforcement::Strict);
        registry.grant(&tree, 1000, 7, 10, EXCLUSIVE, now).unwrap();
        // The claim owner keeps access.
        registry
            .enforce_strict(&tree, 1000, 7, &[10, 11, 12])
            .unwrap();
        // An unclaimed client is blocked inside the claim, including the root.
        for target in [10, 11, 12] {
            assert_eq!(
                registry
                    .enforce_strict(&tree, 1001, 8, &[target])
                    .unwrap_err()
                    .code,
                libc::EACCES
            );
        }
        // Outside the subtree (sibling parent, unrelated root) stays writable.
        registry
            .enforce_strict(&tree, 1001, 8, &[1, 20, 21])
            .unwrap();
        // A second claim owner is still blocked inside the first claim.
        registry.grant(&tree, 1002, 9, 20, EXCLUSIVE, now).unwrap();
        assert_eq!(
            registry
                .enforce_strict(&tree, 1002, 9, &[11])
                .unwrap_err()
                .code,
            libc::EACCES
        );
        registry.enforce_strict(&tree, 1002, 9, &[20, 21]).unwrap();
        // Advisory/off do not block legacy clients.
        let advisory = registry_of(Enforcement::Advisory);
        advisory.enforce_strict(&tree, 1001, 8, &[10]).unwrap();
        let off = registry_of(Enforcement::Off);
        off.enforce_strict(&tree, 1001, 8, &[10]).unwrap();
    }

    fn registry_of(enforcement: Enforcement) -> Registry {
        let mut registry = Registry::new(enforcement);
        if enforcement != Enforcement::Off {
            registry
                .grant(&tree(), 1000, 7, 10, EXCLUSIVE, Instant::now())
                .unwrap();
        }
        registry
    }

    #[test]
    fn release_root_is_idempotent_and_checks_the_root() {
        let tree = tree();
        let now = Instant::now();
        let mut registry = registry(Enforcement::Advisory);
        registry.grant(&tree, 1000, 7, 10, EXCLUSIVE, now).unwrap();
        // A mismatched root keeps the claim in place.
        assert_eq!(
            registry.release_root(1000, 7, 11).unwrap_err().code,
            libc::EINVAL
        );
        assert!(registry.holds(1000, 7));
        registry.release_root(1000, 7, 10).unwrap();
        assert!(!registry.holds(1000, 7));
        // Idempotent when nothing is held.
        registry.release_root(1000, 7, 10).unwrap();
        registry.release_root(1000, 99, 10).unwrap();
        // A clean release leaves no tombstone: the mount may claim again.
        assert!(registry.grant(&tree, 1000, 7, 10, EXCLUSIVE, now).is_ok());
    }

    #[test]
    fn epochs_survive_restart_and_reclaim_beats_the_old_grant() {
        let tree = tree();
        let now = Instant::now();
        let mut old_process = registry(Enforcement::Advisory);
        let old = old_process
            .grant(&tree, 1000, 7, 10, EXCLUSIVE, now)
            .unwrap();
        // Restart: the new registry starts with no in-memory state. Wall time
        // advanced, so its epochs are strictly greater than the old process's.
        std::thread::sleep(Duration::from_millis(2));
        let mut restarted = registry(Enforcement::Advisory);
        let new = restarted
            .grant(
                &tree,
                1000,
                8,
                10,
                EXCLUSIVE,
                now + Duration::from_secs(LEASE_SECONDS + 1),
            )
            .unwrap();
        assert!(new.epoch > old.epoch, "{} <= {}", new.epoch, old.epoch);
        // Monotonic within the restarted process as well.
        restarted.release_root(1000, 8, 10).unwrap();
        let third = restarted
            .grant(
                &tree,
                1000,
                9,
                10,
                EXCLUSIVE,
                now + Duration::from_secs(LEASE_SECONDS + 2),
            )
            .unwrap();
        assert!(third.epoch > new.epoch);
    }

    #[test]
    fn tombstone_fences_only_a_live_second_party_and_ages_out() {
        let tree = tree();
        let now = Instant::now();
        let mut registry = registry(Enforcement::Advisory);
        let first = registry.grant(&tree, 1000, 7, 10, EXCLUSIVE, now).unwrap();
        let expired_at = now + Duration::from_secs(LEASE_SECONDS + 1);
        registry.expire(expired_at);
        assert_eq!(registry.tombstone_count(), 1);
        // A second party claims below the lapsed root while the holder is
        // gone: that is real occupancy, so the returning holder is fenced.
        let second = registry
            .grant(&tree, 1001, 8, 11, EXCLUSIVE, expired_at)
            .unwrap();
        assert_eq!(
            registry
                .grant(&tree, 1000, 7, 10, EXCLUSIVE, expired_at)
                .unwrap_err()
                .code,
            libc::EBUSY
        );
        // Once the second party leaves, the return revives on the old root
        // with its generation preserved (the server kept the namespace).
        registry.release_root(1001, 8, 11).unwrap();
        let revived = registry
            .grant(&tree, 1000, 7, 10, EXCLUSIVE, expired_at)
            .unwrap();
        assert_eq!(revived.epoch, first.epoch);
        assert!(second.epoch > first.epoch);
        assert_eq!(registry.tombstone_count(), 0);
        // Tombstones for ids that never return simply age out after the TTL.
        registry.release_root(1000, 7, 10).unwrap();
        registry.grant(&tree, 1000, 7, 20, EXCLUSIVE, expired_at).unwrap();
        registry.expire(expired_at + Duration::from_secs(LEASE_SECONDS + 1));
        assert_eq!(registry.tombstone_count(), 1);
        registry.expire(expired_at + Duration::from_secs(LEASE_SECONDS + TOMBSTONE_TTL_SECONDS + 2));
        assert_eq!(registry.tombstone_count(), 0);
    }

    #[test]
    fn strict_conflict_under_detects_claims_below_an_ancestor() {
        let tree = tree();
        let now = Instant::now();
        let mut registry = registry(Enforcement::Strict);
        registry.grant(&tree, 1000, 7, 11, EXCLUSIVE, now).unwrap();
        // Bucket-wide mutations see the claim below the bucket directory.
        assert!(registry.strict_conflict_under(&tree, 1000, 0, 10));
        assert!(registry.strict_conflict_under(&tree, 1000, 0, 1));
        assert!(!registry.strict_conflict_under(&tree, 1000, 0, 20));
        // The claim owner itself is exempt.
        assert!(!registry.strict_conflict_under(&tree, 1000, 7, 10));
        // Advisory enforcement never reports conflicts.
        let advisory = registry_of(Enforcement::Advisory);
        assert!(!advisory.strict_conflict_under(&tree, 1000, 0, 1));
    }

    #[test]
    fn expire_verbose_reports_holders_and_snapshot_shows_age() {
        let tree = tree();
        let now = Instant::now();
        let mut registry = registry(Enforcement::Advisory);
        let grant = registry.grant(&tree, 1000, 7, 10, EXCLUSIVE, now).unwrap();
        let snapshot = registry.snapshot(now + Duration::from_secs(30));
        assert_eq!(snapshot.len(), 1);
        assert_eq!(
            (
                snapshot[0].uid,
                snapshot[0].mount,
                snapshot[0].root,
                snapshot[0].epoch
            ),
            (1000, 7, 10, grant.epoch)
        );
        assert_eq!(snapshot[0].age_ms, 30_000);
        let expired = registry.expire_verbose(now + Duration::from_secs(LEASE_SECONDS + 1));
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].age_ms, (LEASE_SECONDS + 1) * 1000);
        assert_eq!(registry.tombstone_count(), 1);
        assert!(registry.snapshot(now).is_empty());
    }

    #[test]
    fn conflict_error_names_the_holder() {
        let tree = tree();
        let now = Instant::now();
        let mut registry = registry(Enforcement::Advisory);
        registry.grant(&tree, 1000, 7, 10, EXCLUSIVE, now).unwrap();
        let error = registry
            .grant(&tree, 1001, 8, 11, EXCLUSIVE, now)
            .unwrap_err();
        assert_eq!(error.code, libc::EBUSY);
        assert!(
            error.message.contains("holder uid=1000 mount=7"),
            "{}",
            error.message
        );
    }

    #[test]
    fn root_claim_is_denied_by_default_and_allowed_on_opt_in() {
        let tree = tree();
        let now = Instant::now();
        // User ruling 2026-11-11: default deny for the filesystem root.
        let mut deny = Registry::new(Enforcement::Advisory);
        let error = deny.grant(&tree, 1000, 7, 1, EXCLUSIVE, now).unwrap_err();
        assert_eq!(error.code, libc::EPERM);
        assert!(
            error.message.contains("claim_root_allow"),
            "{}",
            error.message
        );
        // Subtree claims are unaffected by the root gate.
        assert!(deny.grant(&tree, 1000, 7, 10, EXCLUSIVE, now).is_ok());
        // Off enforcement still answers ENOSYS before the root gate.
        let mut off = Registry::new(Enforcement::Off);
        assert_eq!(
            off.grant(&tree, 1000, 7, 1, EXCLUSIVE, now)
                .unwrap_err()
                .code,
            libc::ENOSYS
        );
        // Explicit opt-in allows the root claim.
        let mut allow = Registry::new(Enforcement::Advisory);
        allow.set_allow_root(true);
        assert!(allow.grant(&tree, 1000, 7, 1, EXCLUSIVE, now).is_ok());
        // With the root claimed, subtrees intersect as before.
        assert_eq!(
            allow
                .grant(&tree, 1001, 8, 10, EXCLUSIVE, now)
                .unwrap_err()
                .code,
            libc::EBUSY
        );
    }

    #[test]
    fn tombstone_is_scoped_to_the_dead_mount_id() {
        let tree = tree();
        let now = Instant::now();
        let mut registry = registry(Enforcement::Advisory);
        registry.grant(&tree, 1000, 7, 10, EXCLUSIVE, now).unwrap();
        let expired_at = now + Duration::from_secs(LEASE_SECONDS + 1);
        registry.expire(expired_at);
        // Same uid, different mount id and an unrelated root: granted.
        assert!(registry
            .grant(&tree, 1000, 8, 20, EXCLUSIVE, expired_at)
            .is_ok());
        // Different uid, dead mount id 7: tombstone is keyed by (uid, mount).
        assert!(registry
            .grant(&tree, 1001, 7, 10, EXCLUSIVE, expired_at)
            .is_ok());
    }

    #[test]
    fn enforce_strict_scales_o_depth_with_500_active_claims_and_exact_semantics() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingMap {
            edges: BTreeMap<u64, u64>,
            parent_calls: AtomicUsize,
            ancestor_calls: AtomicUsize,
        }
        impl Ancestry for CountingMap {
            fn is_ancestor(&self, ancestor: u64, descendant: u64) -> bool {
                self.ancestor_calls.fetch_add(1, Ordering::Relaxed);
                let mut at = descendant;
                for _ in 0..32 {
                    if at == ancestor {
                        return true;
                    }
                    match self.edges.get(&at) {
                        Some(&parent) if parent != 0 && parent != at => at = parent,
                        _ => return false,
                    }
                }
                false
            }
            fn is_root(&self, ino: u64) -> bool {
                self.edges.get(&ino) == Some(&0)
            }
            fn parent_of(&self, ino: u64) -> Option<u64> {
                self.parent_calls.fetch_add(1, Ordering::Relaxed);
                match self.edges.get(&ino) {
                    Some(&parent) if parent != 0 && parent != ino => Some(parent),
                    _ => None,
                }
            }
            fn supports_parent_walk(&self) -> bool {
                true
            }
        }

        // Legacy mock that does NOT implement `parent_of` -> exercises fallback path.
        struct LegacyMap(BTreeMap<u64, u64>);
        impl Ancestry for LegacyMap {
            fn is_ancestor(&self, ancestor: u64, descendant: u64) -> bool {
                let mut at = descendant;
                for _ in 0..32 {
                    if at == ancestor {
                        return true;
                    }
                    match self.0.get(&at) {
                        Some(&parent) if parent != 0 && parent != at => at = parent,
                        _ => return false,
                    }
                }
                false
            }
            fn is_root(&self, ino: u64) -> bool {
                self.0.get(&ino) == Some(&0)
            }
        }

        // Build depth-6 tree with 500 disjoint claimed subtrees + 1 unclaimed subtree.
        let mut edges = BTreeMap::from([(1, 0), (2, 1), (3, 2), (4, 3), (50, 4), (51, 50)]);
        let mut pvc_roots = Vec::with_capacity(500);
        let mut pvc_leaves = Vec::with_capacity(500);
        for i in 0..500u64 {
            let pvc = 10_000 + i * 3;
            let child = pvc + 1;
            let leaf = pvc + 2;
            edges.insert(pvc, 4);
            edges.insert(child, pvc);
            edges.insert(leaf, child);
            pvc_roots.push(pvc);
            pvc_leaves.push(leaf);
        }
        // Add 256 files inside the unclaimed dir 50 for batched check.
        let mut unclaimed_batch = Vec::with_capacity(256);
        for i in 0..256u64 {
            let f = 90_000 + i;
            edges.insert(f, 50);
            unclaimed_batch.push(f);
        }
        let legacy_tree = LegacyMap(edges.clone());
        let counting_tree = CountingMap {
            edges,
            parent_calls: AtomicUsize::new(0),
            ancestor_calls: AtomicUsize::new(0),
        };

        let now = Instant::now();
        let mut reg = registry(Enforcement::Strict);
        for (idx, &pvc) in pvc_roots.iter().enumerate() {
            reg.grant(&counting_tree, 1000, 100 + idx as u64, pvc, EXCLUSIVE, now)
                .unwrap();
        }
        assert_eq!(reg.len(), 500);
        assert_eq!(reg.claims_by_root.len(), 500);

        // Reset counters and verify O(depth) single-target checks across 500 active claims.
        counting_tree.parent_calls.store(0, Ordering::Relaxed);
        counting_tree.ancestor_calls.store(0, Ordering::Relaxed);
        let t0 = Instant::now();
        for i in 0..500usize {
            let owner_mount = 100 + i as u64;
            let leaf = pvc_leaves[i];
            // Owner allowed in its own subtree.
            reg.enforce_strict(&counting_tree, 1000, owner_mount, &[leaf])
                .unwrap();
            // Foreign mount blocked with EACCES inside claimed subtree.
            let err = reg
                .enforce_strict(&counting_tree, 2000, 9999, &[leaf])
                .unwrap_err();
            assert_eq!(err.code, libc::EACCES);
            // Foreign mount allowed in unclaimed sibling.
            reg.enforce_strict(&counting_tree, 2000, 9999, &[51])
                .unwrap();
        }
        let elapsed = t0.elapsed();
        assert_eq!(
            counting_tree.ancestor_calls.load(Ordering::Relaxed),
            0,
            "enforce_strict must use O(depth) parent_of walk, never O(M) is_ancestor"
        );
        // 1500 checks * depth<=6 hops <= 9000 parent_of calls (vs 500*1500*6 = 4,500,000 O(M) calls!).
        let parent_calls = counting_tree.parent_calls.load(Ordering::Relaxed);
        assert!(
            parent_calls <= 10_000,
            "expected O(depth) parent_of calls (<=10_000), got {parent_calls}"
        );
        assert!(
            elapsed < Duration::from_secs(1),
            "1500 strict checks across 500 claims should finish in milliseconds, took {elapsed:?}"
        );

        // Multi-target batch of 256 files sharing parent dir 50 walks up to root ONCE.
        counting_tree.parent_calls.store(0, Ordering::Relaxed);
        reg.enforce_strict(&counting_tree, 2000, 9999, &unclaimed_batch)
            .unwrap();
        let batch_parent_calls = counting_tree.parent_calls.load(Ordering::Relaxed);
        assert!(
            batch_parent_calls <= 270,
            "256 sibling files must share cleared ancestors (<=270 hops), got {batch_parent_calls}"
        );

        // Fallback mock without `parent_of` produces identical semantics.
        reg.enforce_strict(&legacy_tree, 1000, 100, &[pvc_leaves[0]])
            .unwrap();
        assert_eq!(
            reg.enforce_strict(&legacy_tree, 2000, 9999, &[pvc_leaves[0]])
                .unwrap_err()
                .code,
            libc::EACCES
        );
        reg.enforce_strict(&legacy_tree, 2000, 9999, &[51]).unwrap();

        // Release and expiry keep `claims_by_root` strictly synchronized.
        reg.release(1000, 100);
        assert!(!reg.claims_by_root.contains_key(&pvc_roots[0]));
        reg.enforce_strict(&counting_tree, 2000, 9999, &[pvc_leaves[0]])
            .unwrap();
        reg.release_root(1000, 101, pvc_roots[1]).unwrap();
        assert!(!reg.claims_by_root.contains_key(&pvc_roots[1]));
        let expired = reg.expire_verbose(now + Duration::from_secs(LEASE_SECONDS + 1));
        assert_eq!(expired.len(), 498);
        assert!(reg.claims_by_root.is_empty());
    }
}
