//! v0.2 Client-Direct BOS Bypass pure-metadata HTTP API (`/api/v1/direct/*`).
//!
//! `dtfs-server` remains the sole metadata authority while `dtfs-clientd`
//! streams chunk/pack bytes directly to/from BOS. None of the endpoints in this
//! module accept or return file content bytes or BOS credentials.

use super::{claim, lock, FsCell, State};
use dtfs_core::{
    direct::{
        is_valid_digest, DirectBucketTarget, DirectCheckDigestsRequest, DirectCommitBatchReply,
        DirectCommitBatchRequest, DirectObjectLoc, DirectReadPlan, DirectReadPlanBatchReply,
        DirectReadPlanBatchRequest, DirectStorageLayout, DirectUploadLeaseReply,
        DirectUploadLeaseRequest, DIRECT_MAX_CHECK_DIGESTS, DIRECT_MAX_COMMIT_PACKS,
        DIRECT_MAX_COMMIT_WRITES, DIRECT_MAX_LEASE_KEYS, DIRECT_MAX_PACK_BYTES,
        DIRECT_MAX_READ_PLAN_ITEMS,
    },
    fs::{DirectReadPlanContext, HotOrColdInode},
    model::{Identity, CHUNK},
    now_ns,
    storage::Chunks,
    Error, Result,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    path::Path,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
};

/// Maximum JSON request body for `/api/v1/direct/commit-batch` (8 MiB).
pub const DIRECT_COMMIT_MAX_BODY: usize = 8 << 20;
/// Maximum JSON request body for control-plane `/api/v1/direct/*` endpoints (1 MiB).
pub const DIRECT_CONTROL_MAX_BODY: usize = 1 << 20;

const LEASE_TTL_MIN_SECS: u64 = 30;
const LEASE_TTL_MAX_SECS: u64 = 600;
const MAX_ACTIVE_LEASES: usize = 65_536;
const MAX_ACTIVE_LEASES_PER_MOUNT: usize = 256;
const MAX_LEASE_ID_BYTES: usize = 128;

#[derive(Debug, Clone)]
struct UploadLeaseEntry {
    expires_at_ns: u64,
    mount_id: u64,
    owner_uid: Option<u32>,
    keys: Vec<String>,
}

struct UploadLeaseTable {
    entries: BTreeMap<String, UploadLeaseEntry>,
    per_mount: HashMap<u64, usize>,
    total_keys: u64,
    earliest_expiry_ns: u64,
}

impl Default for UploadLeaseTable {
    fn default() -> Self {
        Self {
            entries: BTreeMap::new(),
            per_mount: HashMap::new(),
            total_keys: 0,
            earliest_expiry_ns: u64::MAX,
        }
    }
}

impl UploadLeaseTable {
    fn prune(&mut self, now: u64) {
        if self.entries.is_empty() || now < self.earliest_expiry_ns {
            return;
        }
        self.entries.retain(|_, entry| entry.expires_at_ns > now);
        self.per_mount.clear();
        let mut total_keys = 0u64;
        let mut earliest = u64::MAX;
        for entry in self.entries.values() {
            if entry.mount_id != 0 {
                *self.per_mount.entry(entry.mount_id).or_insert(0) += 1;
            }
            total_keys = total_keys.saturating_add(entry.keys.len() as u64);
            earliest = earliest.min(entry.expires_at_ns);
        }
        self.total_keys = total_keys;
        self.earliest_expiry_ns = earliest;
    }

    fn insert(&mut self, lease_id: String, entry: UploadLeaseEntry) {
        if entry.mount_id != 0 {
            *self.per_mount.entry(entry.mount_id).or_insert(0) += 1;
        }
        self.total_keys = self.total_keys.saturating_add(entry.keys.len() as u64);
        self.earliest_expiry_ns = self.earliest_expiry_ns.min(entry.expires_at_ns);
        if let Some(prev) = self.entries.insert(lease_id, entry) {
            if prev.mount_id != 0 {
                if let Some(cnt) = self.per_mount.get_mut(&prev.mount_id) {
                    *cnt = cnt.saturating_sub(1);
                    if *cnt == 0 {
                        self.per_mount.remove(&prev.mount_id);
                    }
                }
            }
            self.total_keys = self.total_keys.saturating_sub(prev.keys.len() as u64);
        }
    }

    fn remove(&mut self, lease_id: &str) {
        if let Some(removed) = self.entries.remove(lease_id) {
            if removed.mount_id != 0 {
                if let Some(cnt) = self.per_mount.get_mut(&removed.mount_id) {
                    *cnt = cnt.saturating_sub(1);
                    if *cnt == 0 {
                        self.per_mount.remove(&removed.mount_id);
                    }
                }
            }
            self.total_keys = self.total_keys.saturating_sub(removed.keys.len() as u64);
            if self.entries.is_empty() {
                self.earliest_expiry_ns = u64::MAX;
            }
        }
    }
}

/// Active upload leases pinning client-uploaded BOS objects (`chunks/<sha>`,
/// `group-packs/<sha>`) against `data_gc_once` until `CommitDataBatch` lands.
pub struct DirectUploadLeases {
    entries: Mutex<UploadLeaseTable>,
    leases_active: AtomicU64,
    lease_keys_active: AtomicU64,
}

impl Default for DirectUploadLeases {
    fn default() -> Self {
        Self {
            entries: Mutex::new(UploadLeaseTable::default()),
            leases_active: AtomicU64::new(0),
            lease_keys_active: AtomicU64::new(0),
        }
    }
}

fn is_valid_lease_key(key: &str) -> bool {
    let suffix = if let Some(rest) = key.strip_prefix("chunks/") {
        rest
    } else if let Some(rest) = key.strip_prefix("group-packs/") {
        rest
    } else {
        return false;
    };
    !suffix.is_empty() && !suffix.contains('/') && !key.contains("..") && !key.contains('\0')
}

fn generate_lease_id() -> String {
    let mut raw = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut raw);
    format!("ul-{}", hex::encode(raw))
}

impl DirectUploadLeases {
    pub fn new() -> Self {
        Self::default()
    }

    fn sync_gauges_locked(&self, table: &UploadLeaseTable) -> (u64, u64) {
        let leases = table.entries.len() as u64;
        let keys = table.total_keys;
        self.leases_active.store(leases, Ordering::Relaxed);
        self.lease_keys_active.store(keys, Ordering::Relaxed);
        (leases, keys)
    }

    #[allow(dead_code)]
    pub fn upsert_or_release(
        &self,
        req: &DirectUploadLeaseRequest,
    ) -> Result<DirectUploadLeaseReply> {
        self.upsert_or_release_for_uid(req, None)
    }

    pub fn upsert_or_release_for_uid(
        &self,
        req: &DirectUploadLeaseRequest,
        owner_uid: Option<u32>,
    ) -> Result<DirectUploadLeaseReply> {
        self.upsert_or_release_at_uid(req, owner_uid, now_ns())
    }

    #[cfg(test)]
    fn upsert_or_release_at(
        &self,
        req: &DirectUploadLeaseRequest,
        now: u64,
    ) -> Result<DirectUploadLeaseReply> {
        self.upsert_or_release_at_uid(req, None, now)
    }

    fn upsert_or_release_at_uid(
        &self,
        req: &DirectUploadLeaseRequest,
        owner_uid: Option<u32>,
        now: u64,
    ) -> Result<DirectUploadLeaseReply> {
        if req.keys.len() > DIRECT_MAX_LEASE_KEYS {
            return Err(Error::new(
                libc::EINVAL,
                "direct upload lease key count exceeds bound",
            ));
        }
        for key in &req.keys {
            if !is_valid_lease_key(key) {
                return Err(Error::new(
                    libc::EINVAL,
                    "direct upload lease key must be chunks/<id> or group-packs/<id>",
                ));
            }
        }
        if let Some(id) = req.lease_id.as_deref() {
            if id.len() > MAX_LEASE_ID_BYTES || id.contains('\0') {
                return Err(Error::new(libc::EINVAL, "invalid direct upload lease_id"));
            }
        }

        let mut table = lock(&self.entries)?;
        table.prune(now);

        if req.release {
            let lease_id = req.lease_id.clone().unwrap_or_default();
            if !lease_id.is_empty() {
                if let Some(existing) = table.entries.get(&lease_id) {
                    if let (Some(caller), Some(owner)) = (owner_uid, existing.owner_uid) {
                        if caller != 0 && caller != owner {
                            self.sync_gauges_locked(&table);
                            return Err(Error::new(
                                libc::EACCES,
                                "direct upload lease owned by another user",
                            ));
                        }
                    }
                }
                table.remove(&lease_id);
            }
            self.sync_gauges_locked(&table);
            return Ok(DirectUploadLeaseReply {
                lease_id,
                expires_at_ns: 0,
                pinned_keys: 0,
            });
        }

        let lease_id = match req.lease_id.as_deref() {
            Some(id) if !id.is_empty() => id.to_owned(),
            _ => generate_lease_id(),
        };
        let ttl = req.ttl_secs.clamp(LEASE_TTL_MIN_SECS, LEASE_TTL_MAX_SECS);
        let expires_at_ns = now.saturating_add(ttl.saturating_mul(1_000_000_000));

        if table.entries.contains_key(&lease_id) {
            let mut added_keys = 0u64;
            let pinned_keys = {
                let existing = table.entries.get_mut(&lease_id).unwrap();
                if let (Some(caller), Some(owner)) = (owner_uid, existing.owner_uid) {
                    if caller != 0 && caller != owner {
                        self.sync_gauges_locked(&table);
                        return Err(Error::new(
                            libc::EACCES,
                            "direct upload lease owned by another user",
                        ));
                    }
                }
                if !req.keys.is_empty() {
                    let mut seen: BTreeSet<String> = existing.keys.iter().cloned().collect();
                    let mut to_add = Vec::new();
                    for key in &req.keys {
                        if seen.insert(key.clone()) {
                            to_add.push(key.clone());
                        }
                    }
                    if existing.keys.len().saturating_add(to_add.len()) > DIRECT_MAX_LEASE_KEYS {
                        self.sync_gauges_locked(&table);
                        return Err(Error::new(
                            libc::EINVAL,
                            "direct upload lease key count exceeds bound",
                        ));
                    }
                    added_keys = to_add.len() as u64;
                    existing.keys.extend(to_add);
                }
                existing.expires_at_ns = expires_at_ns;
                if existing.owner_uid.is_none() {
                    existing.owner_uid = owner_uid;
                }
                existing.keys.len()
            };
            table.total_keys = table.total_keys.saturating_add(added_keys);
            table.earliest_expiry_ns = table.earliest_expiry_ns.min(expires_at_ns);
            self.sync_gauges_locked(&table);
            return Ok(DirectUploadLeaseReply {
                lease_id,
                expires_at_ns,
                pinned_keys,
            });
        }

        if table.entries.len() >= MAX_ACTIVE_LEASES {
            self.sync_gauges_locked(&table);
            return Err(Error::new(
                libc::ENOSPC,
                "direct upload lease capacity exceeded",
            ));
        }
        if req.mount_id != 0
            && table.per_mount.get(&req.mount_id).copied().unwrap_or(0) >= MAX_ACTIVE_LEASES_PER_MOUNT
        {
            self.sync_gauges_locked(&table);
            return Err(Error::new(
                libc::ENOSPC,
                "per-mount direct upload lease capacity exceeded",
            ));
        }

        let mut deduped = Vec::with_capacity(req.keys.len());
        let mut seen = BTreeSet::new();
        for key in &req.keys {
            if seen.insert(key.as_str()) {
                deduped.push(key.clone());
            }
        }
        let pinned_keys = deduped.len();
        table.insert(
            lease_id.clone(),
            UploadLeaseEntry {
                expires_at_ns,
                mount_id: req.mount_id,
                owner_uid,
                keys: deduped,
            },
        );
        self.sync_gauges_locked(&table);
        Ok(DirectUploadLeaseReply {
            lease_id,
            expires_at_ns,
            pinned_keys,
        })
    }

    pub fn release(&self, lease_id: &str) {
        self.release_for_uid(lease_id, None);
    }

    pub fn release_for_uid(&self, lease_id: &str, owner_uid: Option<u32>) {
        if lease_id.is_empty() {
            return;
        }
        if let Ok(mut table) = self.entries.lock() {
            table.prune(now_ns());
            if let Some(existing) = table.entries.get(lease_id) {
                if let (Some(caller), Some(owner)) = (owner_uid, existing.owner_uid) {
                    if caller != 0 && caller != owner {
                        self.sync_gauges_locked(&table);
                        return;
                    }
                }
            }
            table.remove(lease_id);
            self.sync_gauges_locked(&table);
        }
    }

    pub fn active_keys(&self) -> BTreeSet<String> {
        self.active_keys_at(now_ns())
    }

    fn active_keys_at(&self, now: u64) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        if let Ok(mut table) = self.entries.lock() {
            table.prune(now);
            for entry in table.entries.values() {
                for key in &entry.keys {
                    out.insert(key.clone());
                }
            }
            self.sync_gauges_locked(&table);
        }
        out
    }

    fn prune_and_counts(&self) -> (u64, u64) {
        if let Ok(mut table) = self.entries.lock() {
            table.prune(now_ns());
            self.sync_gauges_locked(&table)
        } else {
            (
                self.leases_active.load(Ordering::Relaxed),
                self.lease_keys_active.load(Ordering::Relaxed),
            )
        }
    }
}

#[derive(Default)]
pub struct DirectMetrics {
    pub check_digests_requests: AtomicU64,
    pub check_digests_hits: AtomicU64,
    pub commit_batches: AtomicU64,
    pub commit_packs: AtomicU64,
    pub commit_writes: AtomicU64,
    pub commit_errors: AtomicU64,
    pub commit_unlinked_skips: AtomicU64,
    pub read_plan_batches: AtomicU64,
    pub read_plan_items: AtomicU64,
    pub rejected_data_ops: AtomicU64,
}

#[derive(Serialize)]
struct DirectCheckDigestsResponse {
    durable: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    locations: Option<BTreeMap<String, DirectObjectLoc>>,
}

pub struct DirectApi {
    pub enabled: bool,
    pub metadata_only: bool,
    pub layout: DirectStorageLayout,
    pub leases: DirectUploadLeases,
    pub metrics: DirectMetrics,
    chunks: Option<Arc<Chunks>>,
}

impl DirectApi {
    pub fn new(enabled: bool, metadata_only: bool, layout: DirectStorageLayout) -> Self {
        Self {
            enabled: enabled || metadata_only,
            metadata_only,
            layout,
            leases: DirectUploadLeases::new(),
            metrics: DirectMetrics::default(),
            chunks: None,
        }
    }

    pub fn set_chunks(&mut self, chunks: Arc<Chunks>) {
        self.chunks = Some(chunks);
    }

    #[cfg(test)]
    pub fn disabled() -> Self {
        Self::new(
            false,
            false,
            DirectStorageLayout {
                layout_epoch: 1,
                chunk_bytes: CHUNK,
                max_pack_bytes: DIRECT_MAX_PACK_BYTES,
                gc_grace_seconds: 0,
                metadata_only: false,
                targets: Vec::new(),
                local_backend: None,
            },
        )
    }

    fn ensure_enabled(&self) -> Result<()> {
        if !self.enabled {
            return Err(Error::new(
                libc::EOPNOTSUPP,
                "direct-bos API is disabled on this server",
            ));
        }
        Ok(())
    }

    pub fn layout(&self) -> Result<Vec<u8>> {
        self.ensure_enabled()?;
        serde_json::to_vec(&self.layout).map_err(Into::into)
    }

    pub fn check_digests(&self, fs: &FsCell, body: &[u8]) -> Result<Vec<u8>> {
        self.ensure_enabled()?;
        let req: DirectCheckDigestsRequest = serde_json::from_slice(body)
            .map_err(|_| Error::new(libc::EINVAL, "invalid direct check-digests JSON"))?;
        if req.digests.len() > DIRECT_MAX_CHECK_DIGESTS {
            return Err(Error::new(
                libc::EINVAL,
                "direct check-digests batch exceeds bound",
            ));
        }
        for digest in &req.digests {
            if !is_valid_digest(digest) {
                return Err(Error::new(
                    libc::EINVAL,
                    "invalid digest in direct check-digests",
                ));
            }
        }
        self.metrics
            .check_digests_requests
            .fetch_add(1, Ordering::Relaxed);
        let (durable, locations) = {
            let fs = fs.read()?;
            fs.check_durable_digests_with_locations(&req.digests)?
        };
        self.metrics
            .check_digests_hits
            .fetch_add(durable.len() as u64, Ordering::Relaxed);
        serde_json::to_vec(&DirectCheckDigestsResponse {
            durable,
            locations: (!locations.is_empty()).then_some(locations),
        })
        .map_err(Into::into)
    }

    pub fn upload_lease(&self, body: &[u8]) -> Result<Vec<u8>> {
        self.upload_lease_inner(None, body)
    }

    pub fn upload_lease_for_uid(&self, owner_uid: u32, body: &[u8]) -> Result<Vec<u8>> {
        self.upload_lease_inner(Some(owner_uid), body)
    }

    fn upload_lease_inner(&self, owner_uid: Option<u32>, body: &[u8]) -> Result<Vec<u8>> {
        self.ensure_enabled()?;
        let req: DirectUploadLeaseRequest = serde_json::from_slice(body)
            .map_err(|_| Error::new(libc::EINVAL, "invalid direct upload-lease JSON"))?;
        // S-P0-1: insert keys into the lease table BEFORE waiting on any
        // concurrent `data_gc_once` deletes for those keys. Because
        // `data_gc_once` registers candidates in `inflight_deletes` BEFORE its
        // final lease recheck, the two paths strictly serialize without data loss.
        let reply = self.leases.upsert_or_release_for_uid(&req, owner_uid)?;
        if !req.release && !req.keys.is_empty() {
            if let Some(chunks) = &self.chunks {
                chunks.wait_inflight_deletes(&req.keys)?;
            }
        }
        serde_json::to_vec(&reply).map_err(Into::into)
    }

    pub fn read_plan_batch(
        &self,
        state: &State,
        body: &[u8],
        id: &Identity,
    ) -> Result<Vec<u8>> {
        self.ensure_enabled()?;
        let req: DirectReadPlanBatchRequest = serde_json::from_slice(body)
            .map_err(|_| Error::new(libc::EINVAL, "invalid direct read-plan-batch JSON"))?;
        self.read_plan_batch_parsed(state, &req, id)
    }

    pub fn read_plan_batch_parsed(
        &self,
        state: &State,
        req: &DirectReadPlanBatchRequest,
        id: &Identity,
    ) -> Result<Vec<u8>> {
        self.ensure_enabled()?;
        if req.reads.len() > DIRECT_MAX_READ_PLAN_ITEMS {
            return Err(Error::new(
                libc::EINVAL,
                "direct read-plan-batch exceeds max item count",
            ));
        }
        self.metrics
            .read_plan_batches
            .fetch_add(1, Ordering::Relaxed);
        self.metrics
            .read_plan_items
            .fetch_add(req.reads.len() as u64, Ordering::Relaxed);
        if req.reads.is_empty() {
            return serde_json::to_vec(&DirectReadPlanBatchReply { plans: Vec::new() })
                .map_err(Into::into);
        }
        // Single brief `fs.read()`: build plans for hot inodes directly and
        // collect `(idx, page_id, digest, ino)` for cold inodes WITHOUT
        // faulting 4,096-inode pages into `InodeMap` or acquiring `fs.write()`.
        let mut plans: Vec<Option<DirectReadPlan>> = vec![None; req.reads.len()];
        let mut cold_items: Vec<(usize, u64, String, u64)> = Vec::new();
        let ctx = {
            let fs = state.fs.read()?;
            let ctx = fs.direct_read_plan_context();
            let max_plan_bytes = ctx.max_plan_bytes();
            for (idx, item) in req.reads.iter().enumerate() {
                if item.size > max_plan_bytes {
                    plans[idx] = Some(DirectReadPlanContext::error_plan(item.ino, libc::EFBIG));
                    continue;
                }
                match fs.inode_or_cold_ref(item.ino) {
                    HotOrColdInode::Hot(inode) => {
                        plans[idx] = Some(ctx.build_plan_for_inode(&inode, item, id));
                    }
                    HotOrColdInode::Cold { page_id, digest } => {
                        cold_items.push((idx, page_id, digest, item.ino));
                    }
                    HotOrColdInode::Missing => {
                        plans[idx] = Some(DirectReadPlanContext::error_plan(item.ino, libc::ENOENT));
                    }
                }
            }
            ctx
        };
        if !cold_items.is_empty() {
            let cold_reqs: Vec<(u64, String, u64)> = cold_items
                .iter()
                .map(|&(_, page_id, ref digest, ino)| (page_id, digest.clone(), ino))
                .collect();
            let decoded = state.page_store.read_cold_inodes_batch(&cold_reqs)?;
            for (idx, _, _, ino) in cold_items {
                let plan = match decoded.get(&ino).and_then(|opt| opt.as_ref()) {
                    Some(inode) => ctx.build_plan_for_inode(inode, &req.reads[idx], id),
                    None => DirectReadPlanContext::error_plan(ino, libc::ENOENT),
                };
                plans[idx] = Some(plan);
            }
        }
        let plans: Vec<DirectReadPlan> = plans
            .into_iter()
            .map(|plan| plan.expect("all read-plan slots populated"))
            .collect();
        serde_json::to_vec(&DirectReadPlanBatchReply { plans }).map_err(Into::into)
    }

    pub fn commit_batch(
        &self,
        state: &State,
        body: &[u8],
        id: &Identity,
    ) -> Result<Vec<u8>> {
        self.ensure_enabled()?;
        let req: DirectCommitBatchRequest = match serde_json::from_slice(body) {
            Ok(req) => req,
            Err(_) => {
                self.metrics.commit_batches.fetch_add(1, Ordering::Relaxed);
                self.metrics.commit_errors.fetch_add(1, Ordering::Relaxed);
                return Err(Error::new(libc::EINVAL, "invalid direct commit-batch JSON"));
            }
        };
        self.commit_batch_parsed(state, &req, 0, id)
    }

    pub fn commit_batch_parsed(
        &self,
        state: &State,
        req: &DirectCommitBatchRequest,
        coherence_epoch: u64,
        id: &Identity,
    ) -> Result<Vec<u8>> {
        self.ensure_enabled()?;
        self.metrics.commit_batches.fetch_add(1, Ordering::Relaxed);
        let outcome = (|| -> Result<DirectCommitBatchReply> {
            if req.packs.len() > DIRECT_MAX_COMMIT_PACKS {
                return Err(Error::new(
                    libc::EINVAL,
                    "direct commit-batch pack count exceeds bound",
                ));
            }
            if req.writes.len() > DIRECT_MAX_COMMIT_WRITES {
                return Err(Error::new(
                    libc::EINVAL,
                    "direct commit-batch write count exceeds bound",
                ));
            }
            if req.standalone_digests.len() > DIRECT_MAX_COMMIT_WRITES {
                return Err(Error::new(
                    libc::EINVAL,
                    "direct commit-batch standalone digest count exceeds bound",
                ));
            }
            for pack in &req.packs {
                pack.validate()?;
            }
            for digest in &req.standalone_digests {
                if !is_valid_digest(digest) {
                    return Err(Error::new(
                        libc::EINVAL,
                        "invalid standalone digest in direct commit-batch",
                    ));
                }
            }
            for write in &req.writes {
                write.validate()?;
            }

            // S-P1-3: Prefer the dedicated `X-DTFS-Coherence-Epoch` header for
            // coherence fencing so an active exclusive-claim epoch in
            // `req.claim_epoch` is never confused with a fenced coherence epoch.
            // For backwards compatibility with coherence-only callers that do not
            // hold an exclusive claim and omit `X-DTFS-Coherence-Epoch`, fall
            // back to checking `req.claim_epoch` only when `(uid, mount_id)` has
            // no active exclusive claim.
            if coherence_epoch != 0 {
                state
                    .coherence
                    .check_fenced_epoch(req.mount_id, coherence_epoch)?;
            }

            let mut targets: Vec<u64> = req.writes.iter().map(|w| w.ino).collect();
            targets.sort_unstable();
            targets.dedup();
            // Pre-fault all unique target inodes (and parent ancestors when
            // strict claims are active) in ONE parallel off-lock batch before
            // acquiring the exclusive `fs.lock()`.
            if !targets.is_empty() {
                state.prefetch_inodes_faultable(&targets)?;
                if super::strict_claims_active(state)? {
                    state.prefetch_ancestors_faultable(&targets)?;
                }
            }

            let reply = state.fs_write_faultable(|fs| {
                // Preserve global lock order (`fs -> claims`) for all claim checks.
                let (has_active_claim, needs_strict) = {
                    let claims = lock(&state.claims)?;
                    let active_claim = claims.active_epoch(id.uid, req.mount_id);
                    if req.claim_epoch != 0
                        && req.mount_id != 0
                        && claims.enforcement() != claim::Enforcement::Off
                        && active_claim != Some(req.claim_epoch)
                    {
                        return Err(Error::new(
                            libc::ESTALE,
                            "direct commit claim_epoch superseded",
                        ));
                    }
                    let needs_strict =
                        claims.enforcement() == claim::Enforcement::Strict && !claims.is_empty();
                    (active_claim.is_some(), needs_strict)
                };
                if needs_strict {
                    if fs.has_cold_pages() {
                        crate::page_store::ensure_ancestors_hot_locked(fs, &targets)?;
                    }
                    lock(&state.claims)?.enforce_strict(fs, id.uid, req.mount_id, &targets)?;
                }
                if coherence_epoch == 0 && !has_active_claim && req.claim_epoch != 0 {
                    state
                        .coherence
                        .check_fenced_epoch(req.mount_id, req.claim_epoch)?;
                }
                super::admit_write(state, fs, "direct_commit_batch", 0)?;
                // `packs`, `standalone_digests`, and `writes` were already
                // validated above strictly outside `state.fs.lock()`.
                fs.commit_data_batch_prevalidated(req, id)
            })?;
            // Release the upload lease AFTER dropping `fs.lock()` so `data_gc_once`
            // (which checks `live_backend_data_keys()` + `leases.active_keys()`
            // under `fs.read()`) never observes a gap between lease and commit.
            if let Some(lease_id) = req.lease_id.as_deref().filter(|s| !s.is_empty()) {
                self.leases.release_for_uid(lease_id, Some(id.uid));
            }
            // Emit cross-client InodeDataChanged coherence events after releasing `fs.lock()`.
            if state.coherence.should_emit_mutation(req.mount_id) {
                let mut changed_inodes: BTreeMap<u64, u64> = BTreeMap::new();
                for item in &reply.results {
                    if item.errno == 0 {
                        changed_inodes
                            .entry(item.ino)
                            .and_modify(|g| *g = (*g).max(item.generation))
                            .or_insert(item.generation);
                    }
                }
                for (ino, new_gen) in changed_inodes {
                    state.coherence.emit_data_changed(req.mount_id, ino, new_gen);
                }
            }
            Ok(reply)
        })();
        match outcome {
            Ok(reply) => {
                self.metrics
                    .commit_packs
                    .fetch_add(reply.packs_registered as u64, Ordering::Relaxed);
                self.metrics
                    .commit_writes
                    .fetch_add(reply.committed as u64, Ordering::Relaxed);
                let unlinked_skips = reply.results.iter().filter(|r| r.unlinked).count() as u64;
                if unlinked_skips > 0 {
                    self.metrics
                        .commit_unlinked_skips
                        .fetch_add(unlinked_skips, Ordering::Relaxed);
                }
                if reply.failed > 0 {
                    self.metrics
                        .commit_errors
                        .fetch_add(reply.failed as u64, Ordering::Relaxed);
                }
                serde_json::to_vec(&reply).map_err(Into::into)
            }
            Err(error) => {
                self.metrics.commit_errors.fetch_add(1, Ordering::Relaxed);
                Err(error)
            }
        }
    }

    pub fn metrics(&self, output: &mut String) {
        use std::fmt::Write as _;
        let (leases_active, lease_keys_active) = self.leases.prune_and_counts();
        let _ = writeln!(
            output,
            concat!(
                "dtfs_direct_bos_enabled {}\n",
                "dtfs_metadata_only {}\n",
                "dtfs_direct_check_digests_requests_total {}\n",
                "dtfs_direct_check_digests_hits_total {}\n",
                "dtfs_direct_commit_batches_total {}\n",
                "dtfs_direct_commit_packs_total {}\n",
                "dtfs_direct_commit_writes_total {}\n",
                "dtfs_direct_commit_errors_total {}\n",
                "dtfs_direct_commit_unlinked_skips_total {}\n",
                "dtfs_direct_read_plan_batches_total {}\n",
                "dtfs_direct_read_plan_items_total {}\n",
                "dtfs_direct_upload_leases_active {}\n",
                "dtfs_direct_upload_lease_keys_active {}\n",
                "dtfs_metadata_only_rejected_data_ops_total {}"
            ),
            u8::from(self.enabled),
            u8::from(self.metadata_only),
            self.metrics.check_digests_requests.load(Ordering::Relaxed),
            self.metrics.check_digests_hits.load(Ordering::Relaxed),
            self.metrics.commit_batches.load(Ordering::Relaxed),
            self.metrics.commit_packs.load(Ordering::Relaxed),
            self.metrics.commit_writes.load(Ordering::Relaxed),
            self.metrics.commit_errors.load(Ordering::Relaxed),
            self.metrics.commit_unlinked_skips.load(Ordering::Relaxed),
            self.metrics.read_plan_batches.load(Ordering::Relaxed),
            self.metrics.read_plan_items.load(Ordering::Relaxed),
            leases_active,
            lease_keys_active,
            self.metrics.rejected_data_ops.load(Ordering::Relaxed),
        );
    }
}

/// Non-secret config projection used to build [`DirectStorageLayout`] without
/// ever deserializing or inspecting `access_key_env` / `secret_key_env`.
#[derive(Deserialize)]
struct ConfigStorageView {
    #[serde(default)]
    s3: Option<StorageLayoutSource>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum StorageLayoutSource {
    Sharded {
        layout_epoch: u64,
        targets: Vec<DirectBucketTarget>,
    },
    Single {
        bucket: String,
        prefix: String,
        endpoint: String,
        region: String,
    },
}

/// Build the non-secret [`DirectStorageLayout`] advertised by
/// `GET /api/v1/direct/layout`. Sorts sharded targets by bucket name ascending
/// to match `dtfs_core::bos::layout::LayoutConfig::validate_structure`.
pub fn build_storage_layout(
    config_json: &[u8],
    local_backend: Option<&Path>,
    gc_grace_seconds: u64,
    metadata_only: bool,
) -> Result<DirectStorageLayout> {
    let view: ConfigStorageView = serde_json::from_slice(config_json)?;
    let (layout_epoch, targets, local_backend) = match (view.s3, local_backend) {
        (
            Some(StorageLayoutSource::Sharded {
                layout_epoch,
                mut targets,
            }),
            _,
        ) => {
            targets.sort_by(|left, right| left.bucket.cmp(&right.bucket));
            (layout_epoch, targets, None)
        }
        (
            Some(StorageLayoutSource::Single {
                bucket,
                prefix,
                endpoint,
                region,
            }),
            _,
        ) => (
            1,
            vec![DirectBucketTarget {
                role: "metadata-data".to_owned(),
                bucket,
                prefix,
                endpoint,
                region,
            }],
            None,
        ),
        (None, Some(path)) => (1, Vec::new(), Some(path.to_string_lossy().into_owned())),
        (None, None) => (1, Vec::new(), None),
    };
    Ok(DirectStorageLayout {
        layout_epoch,
        chunk_bytes: CHUNK,
        max_pack_bytes: DIRECT_MAX_PACK_BYTES,
        gc_grace_seconds,
        metadata_only,
        targets,
        local_backend,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{data_gc_once, test_support, GcConfig};
    use dtfs_core::{
        direct::{
            DirectCheckDigestsReply, DirectMtimeMode, DirectObjectLoc, DirectPackCommit,
            DirectPackMember, DirectReadPlanItem, DirectWriteCommit, DIRECT_MIN_GC_GRACE_SECS,
        },
        fs::Fs,
        model::{Kind, Limits},
        storage::{digest, Backend, Chunks, FileBackend},
    };
    use serde_json::json;
    use std::sync::Arc;

    struct TempDir(std::path::PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "dtfs-direct-api-{tag}-{}-{}",
                std::process::id(),
                rand::random::<u64>()
            ));
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn direct_state(dir: &TempDir, metadata_only: bool) -> (Arc<FileBackend>, State) {
        let mut limits = Limits::default();
        if metadata_only {
            limits.hot_bytes = limits.hot_bytes.min(32 * 1024 * 1024);
            limits.inflight_bytes = limits.inflight_bytes.min(32 * 1024 * 1024);
        }
        let backend = Arc::new(FileBackend::new(dir.0.join("objects")).unwrap());
        let chunks = Arc::new(
            Chunks::new(
                dir.0.join("cache"),
                backend.clone(),
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        let mut fs = Fs::new(chunks.clone(), limits.clone()).unwrap();
        fs.set_metadata_only(metadata_only);
        let mut state = test_support::state(fs, &limits);
        let layout = DirectStorageLayout {
            layout_epoch: 1,
            chunk_bytes: CHUNK,
            max_pack_bytes: DIRECT_MAX_PACK_BYTES,
            gc_grace_seconds: DIRECT_MIN_GC_GRACE_SECS,
            metadata_only,
            targets: Vec::new(),
            local_backend: Some(dir.0.join("objects").to_string_lossy().into_owned()),
        };
        let mut direct = DirectApi::new(true, metadata_only, layout);
        direct.set_chunks(chunks);
        state.direct = direct;
        (backend, state)
    }

    #[test]
    fn direct_layout_discovery_sorts_shards_and_never_leaks_credentials() {
        let raw = serde_json::to_vec(&json!({
            "s3": {
                "layout_epoch": 1,
                "targets": [
                    {
                        "role": "data",
                        "bucket": "dtfs-shard-2",
                        "prefix": "dtfs-ci-prod/live",
                        "endpoint": "https://s3.example.com",
                        "region": "bj",
                        "access_key_env": "SUPER_SECRET_AK_ENV",
                        "secret_key_env": "SUPER_SECRET_SK_ENV"
                    },
                    {
                        "role": "metadata-data",
                        "bucket": "dtfs-shard-0",
                        "prefix": "dtfs-ci-prod/live",
                        "endpoint": "https://s3.example.com",
                        "region": "bj",
                        "access_key_env": "SUPER_SECRET_AK_ENV",
                        "secret_key_env": "SUPER_SECRET_SK_ENV"
                    },
                    {
                        "role": "data",
                        "bucket": "dtfs-shard-1",
                        "prefix": "dtfs-ci-prod/live",
                        "endpoint": "https://s3.example.com",
                        "region": "bj",
                        "access_key_env": "SUPER_SECRET_AK_ENV",
                        "secret_key_env": "SUPER_SECRET_SK_ENV"
                    }
                ]
            }
        }))
        .unwrap();
        let layout = build_storage_layout(&raw, None, DIRECT_MIN_GC_GRACE_SECS, true).unwrap();
        let api = DirectApi::new(true, true, layout);
        let bytes = api.layout().unwrap();
        let text = String::from_utf8(bytes.clone()).unwrap();
        assert!(!text.contains("SUPER_SECRET"));
        assert!(!text.contains("access_key"));
        assert!(!text.contains("secret_key"));

        let decoded: DirectStorageLayout = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(decoded.layout_epoch, 1);
        assert_eq!(decoded.chunk_bytes, CHUNK);
        assert_eq!(decoded.max_pack_bytes, DIRECT_MAX_PACK_BYTES);
        assert_eq!(decoded.gc_grace_seconds, DIRECT_MIN_GC_GRACE_SECS);
        assert!(decoded.metadata_only);
        assert!(decoded.local_backend.is_none());
        let buckets: Vec<&str> = decoded.targets.iter().map(|t| t.bucket.as_str()).collect();
        assert_eq!(
            buckets,
            vec!["dtfs-shard-0", "dtfs-shard-1", "dtfs-shard-2"]
        );
        assert_eq!(decoded.targets[0].role, "metadata-data");

        let disabled = DirectApi::disabled();
        assert_eq!(disabled.layout().unwrap_err().code, libc::EOPNOTSUPP);
    }

    #[test]
    fn direct_upload_lease_pins_uncommitted_pack_against_data_gc() {
        let dir = TempDir::new("gc-pin");
        let (backend, state) = direct_state(&dir, true);

        let pack_bytes = b"in-flight-client-uploaded-pack-payload";
        let pack_sha = digest(pack_bytes);
        let pack_key = format!("group-packs/{pack_sha}");
        let orphan_bytes = b"unleased-orphan-pack-payload";
        let orphan_sha = digest(orphan_bytes);
        let orphan_key = format!("group-packs/{orphan_sha}");
        backend.put(&pack_key, pack_bytes).unwrap();
        backend.put(&orphan_key, orphan_bytes).unwrap();

        // Reject path traversal and non-data prefixes.
        for bad in ["metadata/current", "group-packs/../x", "chunks/"] {
            let req = DirectUploadLeaseRequest {
                lease_id: None,
                mount_id: 7,
                keys: vec![bad.to_owned()],
                ttl_secs: 300,
                release: false,
            };
            assert_eq!(
                state.direct.leases.upsert_or_release(&req).unwrap_err().code,
                libc::EINVAL
            );
        }

        // Pin the in-flight pack via upload-lease API.
        let lease_body = serde_json::to_vec(&DirectUploadLeaseRequest {
            lease_id: None,
            mount_id: 7,
            keys: vec![pack_key.clone()],
            ttl_secs: 300,
            release: false,
        })
        .unwrap();
        let lease_reply: DirectUploadLeaseReply =
            serde_json::from_slice(&state.direct.upload_lease(&lease_body).unwrap()).unwrap();
        assert_eq!(lease_reply.pinned_keys, 1);
        assert!(!lease_reply.lease_id.is_empty());

        let gc = GcConfig {
            interval_seconds: 1,
            dry_run: false,
            batch: 512,
            retain_roots: 2,
            grace_seconds: 0,
            shadow_first_cycle: false,
            sweep_data: true,
            data_batch: 512,
        };
        data_gc_once(&state, backend.as_ref(), &gc, false).unwrap();

        assert!(
            backend.exists(&pack_key).unwrap(),
            "upload-leased pack must NEVER be deleted by data_gc_once"
        );
        assert!(
            !backend.exists(&orphan_key).unwrap(),
            "unleased orphan pack must be swept by data_gc_once"
        );

        // Releasing the lease allows subsequent GC to sweep the pack.
        let release_body = serde_json::to_vec(&DirectUploadLeaseRequest {
            lease_id: Some(lease_reply.lease_id),
            mount_id: 7,
            keys: Vec::new(),
            ttl_secs: 300,
            release: true,
        })
        .unwrap();
        let released: DirectUploadLeaseReply =
            serde_json::from_slice(&state.direct.upload_lease(&release_body).unwrap()).unwrap();
        assert_eq!(released.pinned_keys, 0);

        data_gc_once(&state, backend.as_ref(), &gc, false).unwrap();
        assert!(
            !backend.exists(&pack_key).unwrap(),
            "released uncommitted pack must be swept on next data_gc_once"
        );
    }

    #[test]
    fn direct_check_commit_read_plan_end_to_end_metadata_only() {
        let dir = TempDir::new("e2e");
        let (backend, state) = direct_state(&dir, true);
        let root = Identity::root();

        let (dir_ino, file0_ino, file1_ino) = {
            let mut fs = state.fs.lock().unwrap();
            let dir_ino = fs
                .create("/work", Kind::Dir, 0o755, &root, None)
                .unwrap()
                .ino;
            let file0_ino = fs
                .create("/work/f0.bin", Kind::File, 0o644, &root, None)
                .unwrap()
                .ino;
            let file1_ino = fs
                .create("/work/f1.bin", Kind::File, 0o644, &root, None)
                .unwrap()
                .ino;
            (dir_ino, file0_ino, file1_ino)
        };

        // Grant an exclusive claim on /work to verify claim_epoch fencing.
        let grant = {
            let fs = state.fs.read().unwrap();
            lock(&state.claims)
                .unwrap()
                .grant(
                    &*fs,
                    root.uid,
                    42,
                    dir_ino,
                    claim::EXCLUSIVE,
                    std::time::Instant::now(),
                )
                .unwrap()
        };

        // Client builds a 2-member multi-file pack and uploads it directly to BOS.
        let c0 = vec![b'A'; 4096];
        let c1 = vec![b'B'; 2048];
        let d0 = digest(&c0);
        let d1 = digest(&c1);
        let mut pack_buf = Vec::new();
        pack_buf.extend_from_slice(&c0);
        pack_buf.extend_from_slice(&c1);
        let pack_sha = digest(&pack_buf);
        let pack_key = format!("group-packs/{pack_sha}");
        backend.put(&pack_key, &pack_buf).unwrap();

        // 1. CheckDigests before commit -> neither digest is durable yet.
        let check_req = serde_json::to_vec(&DirectCheckDigestsRequest {
            digests: vec![d0.clone(), d1.clone()],
        })
        .unwrap();
        let check_before: DirectCheckDigestsReply =
            serde_json::from_slice(&state.direct.check_digests(&state.fs, &check_req).unwrap())
                .unwrap();
        assert!(check_before.durable.is_empty());

        // 2. Pin upload lease.
        let lease_reply: DirectUploadLeaseReply = serde_json::from_slice(
            &state
                .direct
                .upload_lease(
                    &serde_json::to_vec(&DirectUploadLeaseRequest {
                        lease_id: None,
                        mount_id: 42,
                        keys: vec![pack_key.clone()],
                        ttl_secs: 300,
                        release: false,
                    })
                    .unwrap(),
                )
                .unwrap(),
        )
        .unwrap();

        // 3. Stale claim_epoch must be rejected with ESTALE (lease stays intact).
        let stale_commit = DirectCommitBatchRequest {
            mount_id: 42,
            claim_epoch: grant.epoch.saturating_sub(1).max(1),
            lease_id: Some(lease_reply.lease_id.clone()),
            packs: vec![DirectPackCommit {
                pack: pack_sha.clone(),
                members: vec![
                    DirectPackMember {
                        id: d0.clone(),
                        offset: 0,
                        len: c0.len() as u32,
                    },
                    DirectPackMember {
                        id: d1.clone(),
                        offset: c0.len() as u32,
                        len: c1.len() as u32,
                    },
                ],
            }],
            standalone_digests: Vec::new(),
            writes: vec![
                DirectWriteCommit {
                    ino: file0_ino,
                    chunk_index: 0,
                    chunk_len: c0.len() as u32,
                    file_size: c0.len() as u64,
                    exact_size: true,
                    digest: d0.clone(),
                    mtime_mode: DirectMtimeMode::Now,
                    mtime_ns: 0,
                },
                DirectWriteCommit {
                    ino: file1_ino,
                    chunk_index: 0,
                    chunk_len: c1.len() as u32,
                    file_size: c1.len() as u64,
                    exact_size: true,
                    digest: d1.clone(),
                    mtime_mode: DirectMtimeMode::Now,
                    mtime_ns: 0,
                },
            ],
        };
        assert_eq!(
            state
                .direct
                .commit_batch(&state, &serde_json::to_vec(&stale_commit).unwrap(), &root)
                .unwrap_err()
                .code,
            libc::ESTALE
        );
        assert!(state.direct.leases.active_keys().contains(&pack_key));

        // 4. Matching claim_epoch commits packs + writes and releases the lease.
        let mut valid_commit = stale_commit;
        valid_commit.claim_epoch = grant.epoch;
        let commit_reply: DirectCommitBatchReply = serde_json::from_slice(
            &state
                .direct
                .commit_batch(&state, &serde_json::to_vec(&valid_commit).unwrap(), &root)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(commit_reply.packs_registered, 1);
        assert_eq!(commit_reply.committed, 2);
        assert_eq!(commit_reply.failed, 0);
        assert!(
            state.direct.leases.active_keys().is_empty(),
            "successful commit_batch must release the upload lease"
        );

        // 5. CheckDigests after commit -> both digests are now durable!
        let check_after: DirectCheckDigestsReply =
            serde_json::from_slice(&state.direct.check_digests(&state.fs, &check_req).unwrap())
                .unwrap();
        assert_eq!(check_after.durable.len(), 2);
        assert!(check_after.durable.contains(&d0));
        assert!(check_after.durable.contains(&d1));

        // 6. GetReadPlanBatch returns exact packed locations under Fs::read().
        let plan_req = serde_json::to_vec(&DirectReadPlanBatchRequest {
            reads: vec![
                DirectReadPlanItem {
                    ino: file0_ino,
                    offset: 0,
                    size: c0.len(),
                },
                DirectReadPlanItem {
                    ino: file1_ino,
                    offset: 0,
                    size: c1.len(),
                },
            ],
        })
        .unwrap();
        let plan_reply: DirectReadPlanBatchReply = serde_json::from_slice(
            &state
                .direct
                .read_plan_batch(&state, &plan_req, &root)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(plan_reply.plans.len(), 2);
        assert_eq!(plan_reply.plans[0].errno, 0);
        assert_eq!(plan_reply.plans[0].extents.len(), 1);
        assert_eq!(
            plan_reply.plans[0].extents[0].base,
            Some(DirectObjectLoc::Packed {
                digest: d0,
                pack: pack_sha.clone(),
                pack_offset: 0,
                pack_len: c0.len() as u32,
            })
        );
        assert_eq!(plan_reply.plans[1].errno, 0);
        assert_eq!(
            plan_reply.plans[1].extents[0].base,
            Some(DirectObjectLoc::Packed {
                digest: d1,
                pack: pack_sha,
                pack_offset: c0.len() as u32,
                pack_len: c1.len() as u32,
            })
        );

        // 7. Verify status enrichment exposes direct_bos & metadata_only.
        let mut status = json!({});
        crate::annotate_status(&state, &mut status).unwrap();
        assert_eq!(status["direct_bos"], json!(true));
        assert_eq!(status["metadata_only"], json!(true));

        // 8. Verify Prometheus metrics output includes every direct-BOS metric.
        let mut metrics = String::new();
        state.direct.metrics(&mut metrics);
        for expected in [
            "dtfs_direct_bos_enabled 1",
            "dtfs_metadata_only 1",
            "dtfs_direct_check_digests_requests_total 2",
            "dtfs_direct_check_digests_hits_total 2",
            "dtfs_direct_commit_batches_total 2",
            "dtfs_direct_commit_packs_total 1",
            "dtfs_direct_commit_writes_total 2",
            "dtfs_direct_commit_errors_total 1",
            "dtfs_direct_read_plan_batches_total 1",
            "dtfs_direct_read_plan_items_total 2",
            "dtfs_direct_upload_leases_active 0",
            "dtfs_direct_upload_lease_keys_active 0",
            "dtfs_metadata_only_rejected_data_ops_total 0",
        ] {
            assert!(
                metrics.contains(expected),
                "missing metric {expected:?} in:\n{metrics}"
            );
        }
    }

    #[test]
    fn direct_upload_lease_ttl_clamping_and_expiry_pruning() {
        let leases = DirectUploadLeases::new();
        let t0 = 1_000_000_000_000u64;
        // TTL below 30s clamps to 30s; above 600s clamps to 600s.
        let r_min = leases
            .upsert_or_release_at(
                &DirectUploadLeaseRequest {
                    lease_id: Some("l-min".into()),
                    mount_id: 1,
                    keys: vec!["chunks/aaa".into()],
                    ttl_secs: 5,
                    release: false,
                },
                t0,
            )
            .unwrap();
        assert_eq!(r_min.expires_at_ns, t0 + 30 * 1_000_000_000);
        let r_max = leases
            .upsert_or_release_at(
                &DirectUploadLeaseRequest {
                    lease_id: Some("l-max".into()),
                    mount_id: 1,
                    keys: vec!["group-packs/bbb".into()],
                    ttl_secs: 9999,
                    release: false,
                },
                t0,
            )
            .unwrap();
        assert_eq!(r_max.expires_at_ns, t0 + 600 * 1_000_000_000);

        // At t0 + 31s, l-min is expired and pruned while l-max stays active.
        let keys = leases.active_keys_at(t0 + 31 * 1_000_000_000);
        assert!(!keys.contains("chunks/aaa"));
        assert!(keys.contains("group-packs/bbb"));
        assert_eq!(leases.leases_active.load(Ordering::Relaxed), 1);
        assert_eq!(leases.lease_keys_active.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn direct_http_routes_require_bearer_auth_and_serve_layout() {
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};

        let dir = TempDir::new("http");
        let (_backend, mut state) = direct_state(&dir, true);
        state.accounts.push(crate::Account {
            username: "root".into(),
            password: "pw".into(),
            token: Some("direct-test-token".into()),
            s3_secret: None,
            id: Identity::root(),
        });
        let state = Arc::new(state);

        let send_http = |raw_req: String| -> String {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let s = state.clone();
            let handle_thread = std::thread::spawn(move || {
                let (mut server_stream, _) = listener.accept().unwrap();
                let parsed = crate::parse(&mut server_stream, &s);
                match parsed {
                    Ok((mut req, _res, _drained)) => {
                        let outcome = crate::handle(&s, &mut req, &mut server_stream, false);
                        crate::finish_http(&s, server_stream, None, outcome);
                    }
                    Err(error) => crate::finish_http(&s, server_stream, None, Err(error)),
                }
            });
            let mut client = TcpStream::connect(addr).unwrap();
            client.write_all(raw_req.as_bytes()).unwrap();
            let mut resp = String::new();
            client.read_to_string(&mut resp).unwrap();
            handle_thread.join().unwrap();
            resp
        };

        // Missing Bearer token -> 401 Unauthorized.
        let unauth = send_http(format!(
            "GET {} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n",
            dtfs_core::direct::DIRECT_LAYOUT_PATH
        ));
        assert!(unauth.starts_with("HTTP/1.1 401 "), "got: {unauth}");

        // Valid Bearer token -> 200 OK with DirectStorageLayout JSON.
        let authed = send_http(format!(
            "GET {} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer direct-test-token\r\nContent-Length: 0\r\n\r\n",
            dtfs_core::direct::DIRECT_LAYOUT_PATH
        ));
        assert!(authed.starts_with("HTTP/1.1 200 "), "got: {authed}");
        let body = authed.split_once("\r\n\r\n").unwrap().1;
        let layout: DirectStorageLayout = serde_json::from_str(body).unwrap();
        assert!(layout.metadata_only);
        assert_eq!(layout.max_pack_bytes, DIRECT_MAX_PACK_BYTES);

        // /metrics includes direct-BOS metrics.
        let metrics_resp =
            send_http("GET /metrics HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n".into());
        assert!(metrics_resp.starts_with("HTTP/1.1 200 "));
        assert!(metrics_resp.contains("dtfs_direct_bos_enabled 1"));
        assert!(metrics_resp.contains("dtfs_metadata_only 1"));
    }

    #[test]
    fn direct_metadata_only_rejects_http_and_json_data_ops_allows_metadata() {
        use base64::{engine::general_purpose::STANDARD, Engine};
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};

        let dir = TempDir::new("meta-only-http");
        let (_backend, mut state) = direct_state(&dir, true);
        state.accounts.push(crate::Account {
            username: "root".into(),
            password: "pw".into(),
            token: Some("meta-only-token".into()),
            s3_secret: None,
            id: Identity::root(),
        });
        let file_ino = {
            let mut fs = state.fs.lock().unwrap();
            fs.create("/seed", dtfs_core::model::Kind::File, 0o644, &Identity::root(), None)
                .unwrap()
                .ino
        };
        let state = Arc::new(state);

        let send_http = |s: &Arc<State>, raw_req: String| -> String {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let s_bg = Arc::clone(s);
            let handle_thread = std::thread::spawn(move || {
                let (mut server_stream, _) = listener.accept().unwrap();
                let parsed = crate::parse(&mut server_stream, &s_bg);
                match parsed {
                    Ok((mut req, _res, _drained)) => {
                        let outcome = crate::handle(&s_bg, &mut req, &mut server_stream, false);
                        crate::finish_http(&s_bg, server_stream, None, outcome);
                    }
                    Err(error) => crate::finish_http(&s_bg, server_stream, None, Err(error)),
                }
            });
            let mut client = TcpStream::connect(addr).unwrap();
            client.write_all(raw_req.as_bytes()).unwrap();
            let mut resp = String::new();
            client.read_to_string(&mut resp).unwrap();
            handle_thread.join().unwrap();
            resp
        };

        let assert_501 = |resp: &str, label: &str| {
            assert!(
                resp.starts_with("HTTP/1.1 501 Not Implemented\r\n"),
                "{label}: expected 501 Not Implemented, got: {resp}"
            );
            let body = resp.split_once("\r\n\r\n").unwrap().1;
            let parsed: serde_json::Value = serde_json::from_str(body).unwrap();
            assert_eq!(parsed["errno"], json!(libc::EOPNOTSUPP), "{label}: {body}");
            assert!(
                parsed["error"]
                    .as_str()
                    .unwrap_or("")
                    .contains("metadata_only"),
                "{label}: {body}"
            );
        };

        let mut expected_rejected = 0u64;
        for (path, extra_headers, body) in [
            (
                "/api/v1/data",
                format!(
                    "X-DTFS-Op: read\r\nX-DTFS-Inode: {file_ino}\r\nX-DTFS-Offset: 0\r\nX-DTFS-Size: 4\r\n"
                ),
                String::new(),
            ),
            (
                "/api/v1/data",
                format!("X-DTFS-Op: write\r\nX-DTFS-Inode: {file_ino}\r\nX-DTFS-Offset: 0\r\n"),
                "abcd".to_owned(),
            ),
            ("/api/v1/read-batch", String::new(), String::new()),
            ("/api/v1/data/read-batch", String::new(), String::new()),
            ("/api/v1/write-batch", String::new(), String::new()),
            ("/api/v1/data/write-batch", String::new(), String::new()),
            ("/api/v1/peer-read", String::new(), "{}".to_owned()),
            ("/api/v1/peer-read-batch", String::new(), "{}".to_owned()),
            ("/api/v1/peer-stage", String::new(), "abcd".to_owned()),
            ("/api/v1/peer-page-pack", String::new(), "abcd".to_owned()),
        ] {
            let req = format!(
                "POST {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer meta-only-token\r\n{extra_headers}Content-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let resp = send_http(&state, req);
            assert_501(&resp, path);
            expected_rejected += 1;
        }

        // JSON /api/v1/rpc data ops are rejected with 501 + EOPNOTSUPP.
        for rpc_body in [
            json!({"op":"read","args":{"ino":file_ino,"offset":0,"size":4}}).to_string(),
            json!({"op":"write","args":{"ino":file_ino,"offset":0,"data":STANDARD.encode(b"hi")}}).to_string(),
            json!({"op":"upload_begin","args":{"path":"/u","size":4}}).to_string(),
            json!({"op":"upload_chunk","args":{}}).to_string(),
            json!({"op":"upload_finish","args":{}}).to_string(),
        ] {
            let req = format!(
                "POST /api/v1/rpc HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer meta-only-token\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{rpc_body}",
                rpc_body.len()
            );
            let resp = send_http(&state, req);
            assert_501(&resp, &rpc_body);
            expected_rejected += 1;
        }

        assert_eq!(
            state
                .direct
                .metrics
                .rejected_data_ops
                .load(Ordering::Relaxed),
            expected_rejected
        );

        // Metadata ops (status, mkdir, stat, list) still succeed.
        for rpc_body in [
            json!({"op":"status","args":{}}).to_string(),
            json!({"op":"mkdir","args":{"path":"/meta-ok"}}).to_string(),
            json!({"op":"stat","args":{"path":"/meta-ok"}}).to_string(),
            json!({"op":"list","args":{"path":"/"}}).to_string(),
        ] {
            let req = format!(
                "POST /api/v1/rpc HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer meta-only-token\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{rpc_body}",
                rpc_body.len()
            );
            let resp = send_http(&state, req);
            assert!(
                resp.starts_with("HTTP/1.1 200 OK\r\n"),
                "metadata op {rpc_body} failed: {resp}"
            );
            let body = resp.split_once("\r\n\r\n").unwrap().1;
            let parsed: serde_json::Value = serde_json::from_str(body).unwrap();
            assert_eq!(parsed["ok"], json!(true), "{rpc_body}: {body}");
        }
        assert_eq!(
            state
                .direct
                .metrics
                .rejected_data_ops
                .load(Ordering::Relaxed),
            expected_rejected,
            "metadata ops must not increment rejected_data_ops"
        );

        let metrics_resp = send_http(
            &state,
            "GET /metrics HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n".into(),
        );
        assert!(metrics_resp.contains(&format!(
            "dtfs_metadata_only_rejected_data_ops_total {expected_rejected}"
        )));

        // Backward compatibility: metadata_only=false still permits JSON read/write.
        let dir_compat = TempDir::new("compat-http");
        let (_b2, mut compat_state) = direct_state(&dir_compat, false);
        compat_state.accounts.push(crate::Account {
            username: "root".into(),
            password: "pw".into(),
            token: Some("compat-token".into()),
            s3_secret: None,
            id: Identity::root(),
        });
        let compat_ino = {
            let mut fs = compat_state.fs.lock().unwrap();
            fs.create("/rw", dtfs_core::model::Kind::File, 0o644, &Identity::root(), None)
                .unwrap()
                .ino
        };
        let compat_state = Arc::new(compat_state);
        let write_body =
            json!({"op":"write","args":{"ino":compat_ino,"offset":0,"data":STANDARD.encode(b"ok")}})
                .to_string();
        let write_resp = send_http(
            &compat_state,
            format!(
                "POST /api/v1/rpc HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer compat-token\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{write_body}",
                write_body.len()
            ),
        );
        assert!(write_resp.starts_with("HTTP/1.1 200 OK\r\n"), "{write_resp}");
        let read_body =
            json!({"op":"read","args":{"ino":compat_ino,"offset":0,"size":2}}).to_string();
        let read_resp = send_http(
            &compat_state,
            format!(
                "POST /api/v1/rpc HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer compat-token\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{read_body}",
                read_body.len()
            ),
        );
        assert!(read_resp.starts_with("HTTP/1.1 200 OK\r\n"), "{read_resp}");
        let read_json: serde_json::Value =
            serde_json::from_str(read_resp.split_once("\r\n\r\n").unwrap().1).unwrap();
        assert_eq!(read_json["ok"], json!(true));
        assert_eq!(read_json["result"]["data"], json!(STANDARD.encode(b"ok")));
    }

    #[test]
    fn direct_metadata_only_native_getxattr_sha256_never_reads_bos() {
        let dir = TempDir::new("meta-only-xattr");
        let (_backend, state) = direct_state(&dir, true);
        let root = Identity::root();
        let file_ino = {
            let mut fs = state.fs.lock().unwrap();
            let ino = fs
                .create("/blob", dtfs_core::model::Kind::File, 0o644, &root, None)
                .unwrap()
                .ino;
            fs.write(ino, 0, b"direct-bos-payload", &root, None).unwrap();
            ino
        };
        let reads_before = state.fs.read().unwrap().chunks.reads.load(Ordering::Relaxed);
        let req = crate::native::Request {
            op: 20, // OP_GETXATTR
            request_id: 1,
            flags: 0,
            ino: file_ino,
            fh: 0,
            offset: 0,
            size: 0,
            len: dtfs_core::model::DIGEST_XATTR.len() as u32,
        };
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        // Without a stored xattr, metadata_only=true returns ENODATA and never reads BOS chunks.
        let err = crate::native::execute_before(
            &state,
            &req,
            dtfs_core::model::DIGEST_XATTR.as_bytes(),
            &root,
            0,
            deadline,
        )
        .unwrap_err();
        assert_eq!(err.code, libc::ENODATA);
        assert_eq!(
            state.fs.read().unwrap().chunks.reads.load(Ordering::Relaxed),
            reads_before,
            "metadata_only native GETXATTR(user.sha256) must not read chunks"
        );

        // Once explicitly stored, metadata_only=true returns the stored xattr with zero chunk reads.
        let stored = vec![0xAB; 32];
        state
            .fs
            .lock()
            .unwrap()
            .set_xattr(
                file_ino,
                dtfs_core::model::DIGEST_XATTR,
                Some(stored.clone()),
                0,
                &root,
            )
            .unwrap();
        let got = crate::native::execute_before(
            &state,
            &req,
            dtfs_core::model::DIGEST_XATTR.as_bytes(),
            &root,
            0,
            deadline,
        )
        .unwrap();
        assert_eq!(got, stored);
        assert_eq!(
            state.fs.read().unwrap().chunks.reads.load(Ordering::Relaxed),
            reads_before
        );
    }

    #[test]
    fn s_p0_1_data_gc_and_upload_lease_serialize_without_data_loss() {
        let dir = TempDir::new("s-p0-1-gc-lease-race");
        let (_backend, state) = direct_state(&dir, true);
        let state = Arc::new(state);
        let chunks = state.fs.read().unwrap().chunks.clone();

        // Case 1: GC puts key in inflight_deletes BEFORE final recheck; concurrent
        // upload_lease inserts into leases FIRST and blocks on inflight_deletes.
        // When GC rechecks leases, it spares the key, removes it from inflight_deletes,
        // and immediately wakes upload_lease.
        let key1 = format!("chunks/{}", digest(b"s-p0-1-case1"));
        let mut guard1 = chunks.begin_data_gc_deletes(vec![key1.clone()]).unwrap();
        let st1 = Arc::clone(&state);
        let key1_clone = key1.clone();
        let lease_thread = std::thread::spawn(move || {
            let body = serde_json::to_vec(&DirectUploadLeaseRequest {
                lease_id: Some("race-lease-1".into()),
                mount_id: 7,
                keys: vec![key1_clone],
                ttl_secs: 60,
                release: false,
            })
            .unwrap();
            st1.direct.upload_lease_for_uid(1000, &body).unwrap()
        });

        // Wait until upload_lease has registered `key1` in the lease table (while still blocked on inflight_deletes).
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while !state.direct.leases.active_keys().contains(&key1) {
            assert!(
                std::time::Instant::now() < deadline,
                "upload_lease must insert key into lease table before waiting on inflight_deletes"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        // Still blocked because GC has not released `key1` from inflight_deletes yet.
        assert!(!lease_thread.is_finished());

        // GC runs final recheck: observes `key1` in leases, spares it, and wakes waiter.
        let live_leases = state.direct.leases.active_keys();
        guard1
            .retain_and_invalidate(|k| !live_leases.contains(k))
            .unwrap();
        assert!(
            guard1.keys().is_empty(),
            "GC must spare newly leased key during final recheck"
        );
        let reply1: DirectUploadLeaseReply =
            serde_json::from_slice(&lease_thread.join().unwrap()).unwrap();
        assert_eq!(reply1.pinned_keys, 1);
        drop(guard1);

        // Case 2: GC already decided `key2` is dead and is mid-BOS-delete; concurrent
        // upload_lease MUST block until `guard2` drops (BOS delete finished).
        let key2 = format!("chunks/{}", digest(b"s-p0-1-case2"));
        let mut guard2 = chunks.begin_data_gc_deletes(vec![key2.clone()]).unwrap();
        guard2.retain_and_invalidate(|_| true).unwrap();
        assert_eq!(guard2.keys(), &[key2.clone()]);

        let st2 = Arc::clone(&state);
        let key2_clone = key2.clone();
        let lease_thread2 = std::thread::spawn(move || {
            let body = serde_json::to_vec(&DirectUploadLeaseRequest {
                lease_id: Some("race-lease-2".into()),
                mount_id: 7,
                keys: vec![key2_clone],
                ttl_secs: 60,
                release: false,
            })
            .unwrap();
            st2.direct.upload_lease_for_uid(1000, &body).unwrap()
        });
        std::thread::sleep(std::time::Duration::from_millis(30));
        assert!(
            !lease_thread2.is_finished(),
            "upload_lease must wait until in-flight BOS delete completes"
        );
        drop(guard2);
        let reply2: DirectUploadLeaseReply =
            serde_json::from_slice(&lease_thread2.join().unwrap()).unwrap();
        assert_eq!(reply2.pinned_keys, 1);
    }

    #[test]
    fn s_p1_3_lease_keepalive_append_owner_uid_locations_and_epoch_separation() {
        let dir = TempDir::new("s-p1-3-direct");
        let (backend, mut state) = direct_state(&dir, true);
        state.coherence = Arc::new(crate::coherence::CoherenceHub::with_timeouts(
            std::time::Duration::from_millis(30),
            std::time::Duration::from_secs(60),
        ));
        let root = Identity::root();
        let k1 = format!("chunks/{}", digest(b"k1"));
        let k2 = format!("chunks/{}", digest(b"k2"));

        // 1. Owner uid 1000 creates lease with k1.
        let r1: DirectUploadLeaseReply = serde_json::from_slice(
            &state
                .direct
                .upload_lease_for_uid(
                    1000,
                    &serde_json::to_vec(&DirectUploadLeaseRequest {
                        lease_id: Some("l-owner".into()),
                        mount_id: 10,
                        keys: vec![k1.clone()],
                        ttl_secs: 30,
                        release: false,
                    })
                    .unwrap(),
                )
                .unwrap(),
        )
        .unwrap();
        assert_eq!(r1.pinned_keys, 1);

        // 2. Keepalive (empty keys) preserves existing k1 and extends expiry.
        let r2: DirectUploadLeaseReply = serde_json::from_slice(
            &state
                .direct
                .upload_lease_for_uid(
                    1000,
                    &serde_json::to_vec(&DirectUploadLeaseRequest {
                        lease_id: Some("l-owner".into()),
                        mount_id: 10,
                        keys: vec![],
                        ttl_secs: 120,
                        release: false,
                    })
                    .unwrap(),
                )
                .unwrap(),
        )
        .unwrap();
        assert_eq!(r2.pinned_keys, 1);
        assert!(r2.expires_at_ns > r1.expires_at_ns);
        assert!(state.direct.leases.active_keys().contains(&k1));

        // 3. Append adds k2 without dropping k1.
        let r3: DirectUploadLeaseReply = serde_json::from_slice(
            &state
                .direct
                .upload_lease_for_uid(
                    1000,
                    &serde_json::to_vec(&DirectUploadLeaseRequest {
                        lease_id: Some("l-owner".into()),
                        mount_id: 10,
                        keys: vec![k2.clone()],
                        ttl_secs: 120,
                        release: false,
                    })
                    .unwrap(),
                )
                .unwrap(),
        )
        .unwrap();
        assert_eq!(r3.pinned_keys, 2);
        let active = state.direct.leases.active_keys();
        assert!(active.contains(&k1) && active.contains(&k2));

        // 4. Different non-root uid 2000 cannot touch or release uid 1000's lease (EACCES).
        assert_eq!(
            state
                .direct
                .upload_lease_for_uid(
                    2000,
                    &serde_json::to_vec(&DirectUploadLeaseRequest {
                        lease_id: Some("l-owner".into()),
                        mount_id: 10,
                        keys: vec![],
                        ttl_secs: 60,
                        release: true,
                    })
                    .unwrap(),
                )
                .unwrap_err()
                .code,
            libc::EACCES
        );
        // Root uid 0 can release.
        state
            .direct
            .upload_lease_for_uid(
                0,
                &serde_json::to_vec(&DirectUploadLeaseRequest {
                    lease_id: Some("l-owner".into()),
                    mount_id: 10,
                    keys: vec![],
                    ttl_secs: 0,
                    release: true,
                })
                .unwrap(),
            )
            .unwrap();
        assert!(state.direct.leases.active_keys().is_empty());

        // 5. Commit a packed chunk and verify check_digests returns optional `locations`.
        let file_ino = state
            .fs
            .lock()
            .unwrap()
            .create("/epoch-test", Kind::File, 0o644, &root, None)
            .unwrap()
            .ino;
        let payload = b"packed-loc-bytes".to_vec();
        let d = digest(&payload);
        let pack_id = digest(b"pack-for-loc");
        backend
            .put(&format!("group-packs/{pack_id}"), &payload)
            .unwrap();

        // Fence mount 55 at coherence lease_epoch=E while granting claim_epoch=C (C != E).
        let sw = state
            .coherence
            .register_or_renew_lease(
                &state.fs,
                &dtfs_core::direct::CoherenceLeaseRequest {
                    mount_id: 55,
                    root_ino: 1,
                    client_kind: dtfs_core::direct::CoherenceClientKind::Fuse,
                    wants_single_writer: true,
                    lease_ttl_secs: 60,
                    release: false,
                },
                0,
            )
            .unwrap();
        // Force recall timeout -> fences sw.lease_epoch!
        let _ = state.coherence.ensure_coherent_access_blocking(
            &state.fs,
            99,
            1,
            &state.sync_recall_gate,
        );
        let req = DirectCommitBatchRequest {
            mount_id: 55,
            claim_epoch: sw.lease_epoch, // claim_epoch happens to equal the fenced coherence epoch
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
                digest: d.clone(),
                mtime_mode: DirectMtimeMode::Now,
                mtime_ns: 0,
            }],
        };
        // 5a. Without an active exclusive claim, legacy coherence-only callers
        // carrying a fenced epoch in `req.claim_epoch` (and no X-DTFS-Coherence-Epoch
        // header) are still fenced with ESTALE.
        assert_eq!(
            state
                .direct
                .commit_batch_parsed(&state, &req, 0, &root)
                .unwrap_err()
                .code,
            libc::ESTALE
        );

        // 5b. Grant a real exclusive claim for mount 55, then verify that
        // explicit fenced `X-DTFS-Coherence-Epoch` is rejected with ESTALE
        // while committing with the active `claim_epoch` (and unfenced/zero
        // coherence epoch) succeeds.
        let active_claim_epoch = {
            let fs = state.fs.read().unwrap();
            let mut claims = state.claims.lock().unwrap();
            claims.set_allow_root(true);
            claims
                .grant(&*fs, 0, 55, 1, claim::EXCLUSIVE, std::time::Instant::now())
                .unwrap()
                .epoch
        };
        let mut req_claimed = req.clone();
        req_claimed.claim_epoch = active_claim_epoch;
        // Fenced X-DTFS-Coherence-Epoch IS rejected with ESTALE even with an active claim.
        assert_eq!(
            state
                .direct
                .commit_batch_parsed(&state, &req_claimed, sw.lease_epoch, &root)
                .unwrap_err()
                .code,
            libc::ESTALE
        );
        // When an active exclusive claim exists and X-DTFS-Coherence-Epoch is 0
        // (or a fresh unfenced epoch), `req.claim_epoch` succeeds without
        // falsely triggering coherence fencing!
        state
            .direct
            .commit_batch_parsed(&state, &req_claimed, 0, &root)
            .unwrap();

        // check_digests returns `locations` containing Pack { pack: pack_id, offset: 0, len }.
        let check_body = serde_json::to_vec(&DirectCheckDigestsRequest {
            digests: vec![d.clone()],
        })
        .unwrap();
        let check_raw = state.direct.check_digests(&state.fs, &check_body).unwrap();
        let check_json: serde_json::Value = serde_json::from_slice(&check_raw).unwrap();
        assert_eq!(check_json["durable"], json!([d]));
        assert_eq!(check_json["locations"][&d]["kind"], json!("packed"));
        assert_eq!(check_json["locations"][&d]["pack"], json!(pack_id));
    }

    #[test]
    fn upload_leases_scale_to_65536_with_per_mount_cap() {
        assert_eq!(MAX_ACTIVE_LEASES, 65_536);
        assert_eq!(MAX_ACTIVE_LEASES_PER_MOUNT, 256);

        let leases = DirectUploadLeases::new();
        let t0 = 1_000_000_000_000u64;
        let key = format!("chunks/{}", "a".repeat(64));
        // Mount 42 acquires up to MAX_ACTIVE_LEASES_PER_MOUNT (256) leases.
        for i in 0..MAX_ACTIVE_LEASES_PER_MOUNT {
            let reply = leases
                .upsert_or_release_at_uid(
                    &DirectUploadLeaseRequest {
                        lease_id: Some(format!("m42-{i}")),
                        mount_id: 42,
                        ttl_secs: 60,
                        keys: vec![key.clone()],
                        release: false,
                    },
                    Some(1000),
                    t0,
                )
                .unwrap();
            assert_eq!(reply.pinned_keys, 1);
        }
        // 257th lease on mount 42 is rejected with ENOSPC so one mount cannot starve others.
        let err = leases
            .upsert_or_release_at_uid(
                &DirectUploadLeaseRequest {
                    lease_id: Some("m42-overflow".into()),
                    mount_id: 42,
                    ttl_secs: 60,
                    keys: vec![key.clone()],
                    release: false,
                },
                Some(1000),
                t0,
            )
            .unwrap_err();
        assert_eq!(err.code, libc::ENOSPC);

        // Disjoint mount 43 is unaffected and acquires its lease immediately.
        let ok = leases
            .upsert_or_release_at_uid(
                &DirectUploadLeaseRequest {
                    lease_id: Some("m43-0".into()),
                    mount_id: 43,
                    ttl_secs: 60,
                    keys: vec![key.clone()],
                    release: false,
                },
                Some(1000),
                t0,
            )
            .unwrap();
        assert_eq!(ok.pinned_keys, 1);
        assert_eq!(
            leases.leases_active.load(Ordering::Relaxed),
            (MAX_ACTIVE_LEASES_PER_MOUNT + 1) as u64
        );

        // Releasing one lease on mount 42 frees a slot immediately.
        leases.release_for_uid("m42-0", Some(1000));
        leases
            .upsert_or_release_at_uid(
                &DirectUploadLeaseRequest {
                    lease_id: Some("m42-replacement".into()),
                    mount_id: 42,
                    ttl_secs: 60,
                    keys: vec![key],
                    release: false,
                },
                Some(1000),
                t0,
            )
            .unwrap();
    }
}
