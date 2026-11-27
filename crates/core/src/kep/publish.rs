//! Five-bucket KEP publisher state machine (design §2-§3, milestone K2/K3
//! client half).
//!
//! Responsibilities:
//!
//! 1. consume parsed KEP records into the absolute [`Mirror`];
//! 2. at a formed `CUT`, publish the complete generation in the frozen order
//!    content (`chunks/<sha>`) → segments (`metadata/seg/<sha>`) → manifest
//!    (`metadata/<sha>`, `DTFSC002` + `kernel-kep-v1`) → fenced pointer CAS
//!    (`metadata/current`, delegated to [`crate::fencing::RootFencer`]);
//! 3. fence publication on `(epoch, generation)`: never regress the durable
//!    root, refuse a fresh/empty namespace over an existing root without an
//!    explicit `--init`, refuse an `UNRESTORED` basis, and invalidate pending
//!    cuts when a later baseline (export epoch) starts;
//! 4. verify the pointer/manifest by digest read-back before reporting a
//!    generation as published;
//! 5. keep restart state: the pointer is the authority; `epoch_floor` from
//!    the caller's state file prevents an epoch regression after a pointer
//!    rollback.
//!
//! Content is never held across phases: one chunk at a time is read from the
//! kernel, SHA-256 verified and PUT (idempotent); an `ENODATA` read means the
//! cut lost its content and must be abandoned in favour of a newer cut
//! (design §3.3).
use crate::fencing::{Config as FenceConfig, RootFencer};
use crate::kep::manifest::{
    decode_root, encode_segment, segment_batches, segment_key, snapshot_manifest, KepLayout,
    KepManifest, SegmentRef, KEP_RECORD_VERSION,
};
use crate::kep::mirror::{Mirror, MirrorEvent, ROOT_INO};
use crate::kep::record::{Basis, Record};
use crate::storage::{digest as sha256_hex, Backend};
use crate::{now_ns, Error, Result};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;
use std::time::Duration;

pub const POINTER_KEY: &str = "metadata/current";
pub const POINTER_LIMIT: usize = 128;
/// Write-ahead export-epoch floor (design §1.3 "publish/epoch 指针"). Written
/// on explicit `--init`, honoured on every start even if the pointer rolls
/// back. Lives in the unknown `publish/` class, which the metadata GC never
/// sweeps.
pub const EPOCH_KEY: &str = "publish/epoch-v1";

#[derive(Clone, Debug)]
pub struct PublishConfig {
    /// Extent-run granularity pinned by the layout identity.
    pub tree_gran: u32,
    /// Layout epoch pinned by the layout identity (K1 leaves the record field
    /// unstamped; a nonzero record value must match).
    pub layout_epoch: u64,
    pub segment_inodes: u64,
    pub metadata_limit: usize,
    pub max_content_bytes: u64,
    pub retry_attempts: u32,
    pub retry_backoff: Duration,
    /// Explicit `--init`: permits the first publication and a fresh namespace
    /// to supersede an existing durable root (design D10/§3.2 rule 3).
    pub fresh_init: bool,
    /// Bounded queue of formed cuts; older entries are dropped.
    pub cut_queue: usize,
    /// Re-read every segment object by digest during read-back verification.
    pub deep_verify: bool,
    /// Hard bound on the in-process durable-digest set. Eviction is a false
    /// negative (the object is re-checked with an existence probe), never a
    /// false positive.
    pub durable_capacity: usize,
}

impl Default for PublishConfig {
    fn default() -> Self {
        Self {
            tree_gran: 1 << 20,
            layout_epoch: 1,
            segment_inodes: crate::kep::manifest::DEFAULT_SEGMENT_INODES,
            metadata_limit: 512 << 20,
            max_content_bytes: 4 << 20,
            retry_attempts: 3,
            retry_backoff: Duration::from_millis(200),
            fresh_init: false,
            cut_queue: 4,
            deep_verify: false,
            durable_capacity: 1 << 20,
        }
    }
}

impl PublishConfig {
    fn validate(&self) -> Result<()> {
        if self.tree_gran == 0
            || self.segment_inodes == 0
            || self.metadata_limit == 0
            || self.max_content_bytes == 0
            || self.cut_queue == 0
            || self.durable_capacity == 0
        {
            return Err(Error::new(libc::EINVAL, "invalid publisher configuration"));
        }
        Ok(())
    }
}

/// A consistent cut tagged with the export epoch that produced it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cut {
    pub export_epoch: u64,
    pub generation: u64,
    pub seq: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Published {
    pub epoch: u64,
    pub export_epoch: u64,
    pub generation: u64,
    pub export_generation: u64,
    pub manifest: String,
    pub ns: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Idle,
    Content,
    Segments,
    Manifest,
    Pointer,
}

impl Phase {
    pub fn as_str(self) -> &'static str {
        match self {
            Phase::Idle => "idle",
            Phase::Content => "content",
            Phase::Segments => "segments",
            Phase::Manifest => "manifest",
            Phase::Pointer => "pointer",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublishOutcome {
    Published {
        generation: u64,
        export_generation: u64,
        manifest: String,
    },
    NoCut,
    NotReady(&'static str),
    CutInvalid(&'static str),
    FencedOut(String),
    Failed {
        phase: &'static str,
        message: String,
    },
}

/// Content byte source for a pending EXTENT (kernel `IOC_CHUNK_READ` in the
/// exporter binary, an in-process map in tests). `ENODATA` means the chunk
/// was released — the cut is invalid and must be abandoned.
pub trait ContentSource {
    fn read_content(&mut self, cid: u64, digest: &[u8; 32], len: u64) -> Result<Vec<u8>>;
    /// Kernel `IOC_CHUNK_ACK`: status 0 = durable, <0 = permanent failure.
    fn acknowledge(&mut self, digest: &[u8; 32], status: i32) -> Result<()>;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StreamStep {
    Record(Vec<u8>),
    /// Kernel answered `-EAGAIN`: nothing to say right now.
    Idle,
    /// The synthetic/scripted stream has ended (a real device never does).
    End,
}

/// Record source for the export loop.
pub trait ExportSource: ContentSource {
    fn next_step(&mut self) -> Result<StreamStep>;
    fn ack_cursor(&mut self, seq: u64) -> Result<()>;
    /// Re-issue `IOC_CHECKPOINT` with the BASELINE flag after `-ENODATA`.
    fn request_baseline(&mut self) -> Result<()>;
}

#[derive(Clone, Debug)]
pub struct LoopOptions {
    /// 0 = run until the source ends.
    pub publish_limit: u64,
    /// 0 = no record-count limit.
    pub record_limit: u64,
    pub idle_sleep: Duration,
    pub ack_batch: u64,
    pub max_consecutive_failures: u32,
    pub failure_backoff: Duration,
    /// Bounded wait for a watermark; `None` runs the stream normally.
    pub barrier: Option<Barrier>,
}

impl Default for LoopOptions {
    fn default() -> Self {
        Self {
            publish_limit: 0,
            record_limit: 0,
            idle_sleep: Duration::from_millis(200),
            ack_batch: 256,
            max_consecutive_failures: 8,
            failure_backoff: Duration::from_millis(500),
            barrier: None,
        }
    }
}

fn barrier_watermark(publisher: &KepPublisher, mode: BarrierMode) -> u64 {
    match mode {
        BarrierMode::Exported => publisher.counters().kernel_generation,
        BarrierMode::Published => publisher.counters().publish_generation,
    }
}

/// Publication barrier (design §2.6): wait, bounded, for a watermark to
/// reach `generation`. `Exported` answers L1 (`kernel_generation` observed on
/// applied records); `Published` answers L3 (the durable pointer generation).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BarrierMode {
    Exported,
    Published,
}

#[derive(Clone, Copy, Debug)]
pub struct Barrier {
    pub mode: BarrierMode,
    pub generation: u64,
    pub timeout: Duration,
}

#[derive(Clone, Debug, Default)]
pub struct LoopReport {
    pub records: u64,
    pub published: u64,
    pub cut_drops: u64,
    pub baseline_required: u64,
}

#[derive(Default)]
pub struct PublishCounters {
    pub exported_records: u64,
    pub exported_bytes: u64,
    pub applied_seq: u64,
    pub kernel_generation: u64,
    pub export_epoch: u64,
    pub fences: u64,
    pub baseline_required: u64,
    pub cursor_expired: u64,
    pub content_pending_chunks: u64,
    pub content_pending_bytes: u64,
    pub content_read_missing: u64,
    pub content_read_bytes: u64,
    pub content_acks_failed: u64,
    pub publish_count: u64,
    pub publish_generation: u64,
    pub publish_export_generation: u64,
    pub publish_manifest: String,
    pub publish_ns: u64,
    pub publish_lag_ms: u64,
    pub conflicts: u64,
    pub fenced: u64,
    pub retries: u64,
    pub cut_drops_stale_epoch: u64,
    pub cut_drops_invalid_content: u64,
    pub cut_drops_overflow: u64,
    pub objects_chunks: u64,
    pub objects_segments: u64,
    pub objects_manifests: u64,
    pub bytes_chunks: u64,
    pub bytes_segments: u64,
    pub bytes_manifests: u64,
    pub segments_reused: u64,
    pub readback_failures: u64,
    pub failures: BTreeMap<&'static str, u64>,
}

impl PublishCounters {
    fn fail(&mut self, phase: Phase) {
        *self.failures.entry(phase.as_str()).or_insert(0) += 1;
    }
}

struct RootInfo {
    digest: String,
    manifest: KepManifest,
}

fn read_root(backend: &dyn Backend, limit: usize) -> Result<Option<RootInfo>> {
    let pointer = match backend.get(POINTER_KEY, POINTER_LIMIT) {
        Ok(pointer) => pointer,
        Err(error) if error.code == libc::ENOENT => return Ok(None),
        Err(error) => return Err(error),
    };
    let digest = String::from_utf8(pointer)
        .map_err(|_| Error::new(libc::EIO, "durable root pointer is not UTF-8"))?;
    if digest.len() != 64 || !digest.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(Error::new(libc::EIO, "durable root pointer is not a digest"));
    }
    let bytes = backend.get(&format!("metadata/{digest}"), limit)?;
    if sha256_hex(&bytes) != digest {
        return Err(Error::new(
            libc::EIO,
            "durable root object does not match its content address",
        ));
    }
    let manifest = decode_root(&bytes, limit)?;
    Ok(Some(RootInfo { digest, manifest }))
}

/// Read the persisted export-epoch floor (`publish/epoch-v1`); absent or
/// malformed records are treated as absent (additive evidence only).
pub fn read_epoch_floor(backend: &dyn Backend) -> Result<u64> {
    match backend.get(EPOCH_KEY, 4096) {
        Ok(bytes) => match serde_json::from_slice::<serde_json::Value>(&bytes) {
            Ok(value) => Ok(value
                .get("epoch")
                .and_then(|epoch| epoch.as_u64())
                .unwrap_or(0)),
            Err(_) => Ok(0),
        },
        Err(error) if error.code == libc::ENOENT => Ok(0),
        Err(error) => Err(error),
    }
}

pub fn write_epoch_floor(backend: &dyn Backend, epoch: u64) -> Result<()> {
    let record = serde_json::json!({
        "v": 1,
        "dialect": crate::kep::manifest::KEP_DIALECT,
        "epoch": epoch,
        "updated_ns": now_ns(),
    });
    backend.put(EPOCH_KEY, &serde_json::to_vec(&record)?)
}

enum FenceDecision {
    Allowed(u64),
    Refused(String),
}

pub struct KepPublisher {
    backend: Arc<dyn Backend>,
    fence: RootFencer,
    config: PublishConfig,
    mirror: Mirror,
    /// Durable (fencing) epoch, assigned once per publisher incarnation.
    epoch: u64,
    epoch_floor: u64,
    /// Export epoch: bumped on every baseline (EPOCH record). Cuts tagged
    /// with an older export epoch are stale and never publish.
    export_epoch: u64,
    /// Kernel export lineage id (`EPOCH.aux`, preserved across H2 handover).
    kernel_export_epoch: u64,
    cuts: VecDeque<Cut>,
    published: Option<Published>,
    counters: PublishCounters,
    phase: Phase,
    durable: BTreeSet<[u8; 32]>,
    durable_order: VecDeque<[u8; 32]>,
    blocked_until_dirty: bool,
    #[cfg(test)]
    pub pre_pointer_hook: Option<Box<dyn FnMut(&mut KepPublisher)>>,
}

impl KepPublisher {
    pub fn new(
        backend: Arc<dyn Backend>,
        fence_config: FenceConfig,
        config: PublishConfig,
        epoch_floor: u64,
    ) -> Result<Self> {
        config.validate()?;
        fence_config.validate()?;
        let fence = RootFencer::new(backend.clone(), fence_config);
        fence.probe()?;
        let published = match read_root(backend.as_ref(), config.metadata_limit)? {
            Some(root) => Some(Published {
                epoch: root.manifest.epoch,
                export_epoch: 0,
                generation: root.manifest.generation,
                export_generation: root.manifest.export_generation,
                manifest: root.digest,
                ns: root.manifest.published_ns,
            }),
            None => None,
        };
        let mut publisher = Self {
            backend,
            fence,
            config,
            mirror: Mirror::default(),
            epoch: 0,
            epoch_floor,
            export_epoch: 0,
            kernel_export_epoch: 0,
            cuts: VecDeque::new(),
            published,
            counters: PublishCounters::default(),
            phase: Phase::Idle,
            durable: BTreeSet::new(),
            durable_order: VecDeque::new(),
            blocked_until_dirty: false,
            #[cfg(test)]
            pre_pointer_hook: None,
        };
        if let Some(published) = &publisher.published {
            publisher.counters.publish_generation = published.generation;
            publisher.counters.publish_export_generation = published.export_generation;
            publisher.counters.publish_manifest = published.manifest.clone();
            publisher.counters.publish_ns = published.ns;
        }
        Ok(publisher)
    }

    pub fn mirror(&self) -> &Mirror {
        &self.mirror
    }
    pub fn counters(&self) -> &PublishCounters {
        &self.counters
    }
    pub fn published(&self) -> Option<&Published> {
        self.published.as_ref()
    }
    pub fn epoch(&self) -> u64 {
        self.epoch
    }
    pub fn export_epoch(&self) -> u64 {
        self.export_epoch
    }
    pub fn phase(&self) -> Phase {
        self.phase
    }
    pub fn applied_seq(&self) -> u64 {
        self.mirror.applied_seq()
    }
    pub fn pending_cuts(&self) -> usize {
        self.cuts.len()
    }
    pub fn fencing_status(&self) -> crate::fencing::FencingStatus {
        self.fence.status()
    }

    pub fn note_export_bytes(&mut self, bytes: usize) {
        self.counters.exported_bytes = self.counters.exported_bytes.saturating_add(bytes as u64);
    }

    /// Kernel signalled `-ENODATA` (cursor expired / baseline required).
    pub fn note_baseline_required(&mut self) {
        self.counters.baseline_required += 1;
        self.counters.cursor_expired += 1;
        let dropped = self.cuts.len() as u64;
        self.counters.cut_drops_stale_epoch += dropped;
        self.cuts.clear();
        self.mirror.invalidate_baseline();
        self.blocked_until_dirty = false;
    }

    /// Apply one KEP record. Returns the formed cut (also queued internally)
    /// when the record closed a consistent generation.
    pub fn apply_record(&mut self, record: &Record) -> Result<Option<Cut>> {
        self.counters.exported_records += 1;
        let event = self.mirror.apply(record)?;
        if self.mirror.take_dirty_touched() {
            // New absolute state arrived: a cut abandoned on missing content
            // may be publishable again.
            self.blocked_until_dirty = false;
        }
        match event {
            MirrorEvent::Epoch {
                basis,
                tree_gran,
                layout_epoch,
                ..
            } => {
                // Basis RESTORED/UNRESTORED: K1 never emits them and the
                // frozen EPOCH body carries no manifest reference, so those
                // bases are refused at publication time (`fence_decision`).
                let _ = basis;
                if tree_gran != self.config.tree_gran {
                    return Err(Error::new(
                        libc::EINVAL,
                        format!(
                            "KEP tree_gran {tree_gran} differs from the layout-pinned {}",
                            self.config.tree_gran
                        ),
                    ));
                }
                if layout_epoch != 0 && layout_epoch != self.config.layout_epoch {
                    return Err(Error::new(
                        libc::EINVAL,
                        format!(
                            "KEP layout_epoch {layout_epoch} differs from the layout-pinned {}",
                            self.config.layout_epoch
                        ),
                    ));
                }
                if self.epoch == 0 {
                    let root_epoch = self.published.as_ref().map_or(0, |p| p.epoch);
                    self.epoch = self.epoch_floor.max(root_epoch).saturating_add(1).max(1);
                }
                self.kernel_export_epoch = record.header().aux;
                self.export_epoch = self.export_epoch.saturating_add(1);
                let dropped = self.cuts.len() as u64;
                self.counters.cut_drops_stale_epoch += dropped;
                self.cuts.clear();
                self.mirror.set_epoch(self.epoch);
                self.counters.export_epoch = self.export_epoch;
                self.blocked_until_dirty = false;
            }
            MirrorEvent::BaselineDone { generation, .. } => {
                self.counters.kernel_generation =
                    self.counters.kernel_generation.max(generation);
                self.blocked_until_dirty = false;
            }
            MirrorEvent::Cut { generation, seq } => {
                self.counters.kernel_generation =
                    self.counters.kernel_generation.max(generation);
                let cut = Cut {
                    export_epoch: self.export_epoch,
                    generation,
                    seq,
                };
                while self.cuts.len() >= self.config.cut_queue {
                    self.cuts.pop_front();
                    self.counters.cut_drops_overflow += 1;
                }
                self.cuts.push_back(cut.clone());
                self.counters.applied_seq = self.mirror.applied_seq();
                self.counters.kernel_generation = self.mirror.kernel_generation();
                return Ok(Some(cut));
            }
            MirrorEvent::Record => {}
        }
        self.counters.applied_seq = self.mirror.applied_seq();
        self.counters.kernel_generation = self.mirror.kernel_generation();
        Ok(None)
    }

    fn drop_cut(&mut self, cut: &Cut, reason: &'static str) {
        self.cuts.retain(|pending| pending.seq > cut.seq);
        match reason {
            "stale_epoch" => self.counters.cut_drops_stale_epoch += 1,
            "invalid_content" => self.counters.cut_drops_invalid_content += 1,
            _ => {}
        }
    }

    fn fence_decision(&self, cut: &Cut) -> Result<FenceDecision> {
        let basis = self
            .mirror
            .basis()
            .ok_or_else(|| Error::new(libc::EINVAL, "no EPOCH record observed yet"))?;
        if basis == Basis::Unrestored {
            return Ok(FenceDecision::Refused(
                "KEP basis UNRESTORED: a restarted namespace must not overwrite a durable root"
                    .to_string(),
            ));
        }
        if basis == Basis::Restored {
            return Ok(FenceDecision::Refused(
                "KEP basis RESTORED cannot be validated: the frozen EPOCH body carries no \
                 manifest reference (K1); publishing on a restored basis requires K4"
                    .to_string(),
            ));
        }
        let root = read_root(self.backend.as_ref(), self.config.metadata_limit)?;
        let Some(root) = root else {
            if !self.config.fresh_init {
                return Ok(FenceDecision::Refused(
                    "no durable root exists; an explicit --init is required for the first publication"
                        .to_string(),
                ));
            }
            return Ok(FenceDecision::Allowed(cut.generation.max(1)));
        };
        let same_kernel_lineage = self.kernel_export_epoch != 0
            && root.manifest.kernel_export_epoch == self.kernel_export_epoch;
        if !self.config.fresh_init && !same_kernel_lineage {
            return Ok(FenceDecision::Refused(
                "a fresh kernel namespace over an existing durable root requires an explicit --init"
                    .to_string(),
            ));
        }
        if self.epoch < root.manifest.epoch {
            return Ok(FenceDecision::Refused(format!(
                "export epoch {} is older than the durable epoch {}",
                self.epoch, root.manifest.epoch
            )));
        }
        if self.epoch == root.manifest.epoch && cut.generation <= root.manifest.export_generation {
            return Ok(FenceDecision::Refused(format!(
                "export generation {} is not newer than the durable export generation {}",
                cut.generation, root.manifest.export_generation
            )));
        }
        let fence_generation = if self.epoch == root.manifest.epoch {
            cut.generation
        } else if same_kernel_lineage {
            cut.generation.max(
                root.manifest
                    .generation
                    .max(self.published.as_ref().map_or(0, |p| p.generation))
                    .saturating_add(1),
            )
        } else {
            // Cross-epoch publication: keep the durable (fencing) generation
            // strictly monotone even though the kernel ns_gen restarted.
            root.manifest
                .generation
                .max(self.published.as_ref().map_or(0, |p| p.generation))
                .saturating_add(1)
        };
        Ok(FenceDecision::Allowed(fence_generation))
    }

    /// Record a digest as durable in this process; the set is bounded and
    /// eviction only causes a later existence probe (idempotent PUT / HEAD).
    fn mark_durable(&mut self, digest: [u8; 32]) {
        if self.durable.insert(digest) {
            self.durable_order.push_back(digest);
            while self.durable.len() > self.config.durable_capacity {
                if let Some(oldest) = self.durable_order.pop_front() {
                    self.durable.remove(&oldest);
                }
            }
        }
    }

    fn extents(&self) -> Vec<(u64, u64, [u8; 32], u64, u64)> {
        let mut out = Vec::new();
        for (ino, node) in self.mirror.inodes() {
            for (index, extent) in &node.extents {
                out.push((*ino, *index, extent.digest, extent.len, extent.cid));
            }
        }
        out
    }

    /// Publish the newest formed cut, if any is publishable.
    pub fn publish_latest(&mut self, content: &mut dyn ContentSource) -> Result<PublishOutcome> {
        if !self.mirror.baseline_done() {
            return Ok(PublishOutcome::NotReady("baseline"));
        }
        if self.blocked_until_dirty {
            return Ok(PublishOutcome::NotReady("content-missing"));
        }
        let Some(cut) = self.cuts.back().cloned() else {
            return Ok(PublishOutcome::NoCut);
        };
        if cut.export_epoch != self.export_epoch {
            self.drop_cut(&cut, "stale_epoch");
            return Ok(PublishOutcome::NotReady("stale-epoch-cut"));
        }
        let same_epoch_published = self
            .published
            .as_ref()
            .filter(|published| published.epoch == self.epoch)
            .map(|published| published.export_generation);
        if let Some(published_export) = same_epoch_published {
            if cut.generation < published_export {
                self.counters.fenced += 1;
                self.drop_cut(&cut, "stale_epoch");
                return Ok(PublishOutcome::FencedOut(format!(
                    "export generation {} is older than the published export generation {published_export}",
                    cut.generation
                )));
            }
            if cut.generation == published_export {
                self.cuts.retain(|pending| pending.seq > cut.seq);
                return Ok(PublishOutcome::NoCut);
            }
        }
        let fence_generation = match self.fence_decision(&cut)? {
            FenceDecision::Allowed(generation) => generation,
            FenceDecision::Refused(reason) => {
                self.counters.fenced += 1;
                self.drop_cut(&cut, "stale_epoch");
                return Ok(PublishOutcome::FencedOut(reason));
            }
        };

        // Phase 1: content. Pending set from this cut's reachable extents.
        self.phase = Phase::Content;
        let extents = self.extents();
        let pending: Vec<_> = extents
            .iter()
            .filter(|(_, _, digest, _, _)| !self.durable.contains(digest))
            .cloned()
            .collect();
        self.counters.content_pending_chunks = pending.len() as u64;
        self.counters.content_pending_bytes = pending.iter().map(|(_, _, _, len, _)| *len).sum();
        let retry_attempts = self.config.retry_attempts;
        let retry_backoff = self.config.retry_backoff;
        for (ino, index, digest, len, cid) in pending {
            if len == 0 || len > self.config.max_content_bytes {
                self.phase = Phase::Idle;
                return Err(Error::new(
                    libc::EINVAL,
                    format!("extent {ino}/{index} length {len} is outside the content bound"),
                ));
            }
            let key = format!("chunks/{}", hex::encode(digest));
            let backend = self.backend.clone();
            match backend.exists(&key) {
                Ok(true) => {
                    // Historical durable content (e.g. after a control-plane
                    // restart lost the kernel's durable set).
                    self.mark_durable(digest);
                    let _ = content.acknowledge(&digest, 0);
                    self.counters.objects_chunks += 1;
                    continue;
                }
                Ok(false) => {}
                Err(error) => return Err(error),
            }
            let read = retry_call(retry_attempts, retry_backoff, &mut self.counters.retries, || {
                content.read_content(cid, &digest, len)
            });
            let bytes = match read {
                Ok(bytes) => bytes,
                Err(error) if error.code == libc::ENODATA => {
                    // Cut invalid: the kernel released this chunk because a
                    // newer state stopped referencing it. Abandon the cut.
                    self.counters.content_read_missing += 1;
                    self.counters.content_pending_chunks = 0;
                    self.counters.content_pending_bytes = 0;
                    self.drop_cut(&cut, "invalid_content");
                    self.blocked_until_dirty = true;
                    self.phase = Phase::Idle;
                    return Ok(PublishOutcome::CutInvalid("content-missing"));
                }
                Err(error) => {
                    self.counters.fail(Phase::Content);
                    self.phase = Phase::Idle;
                    return Ok(PublishOutcome::Failed {
                        phase: Phase::Content.as_str(),
                        message: error.to_string(),
                    });
                }
            };
            if bytes.len() as u64 != len || sha256_hex(&bytes) != hex::encode(digest) {
                self.counters.fail(Phase::Content);
                self.phase = Phase::Idle;
                return Err(Error::new(
                    libc::EIO,
                    format!("content for chunk {} failed SHA-256/length verification", hex::encode(digest)),
                ));
            }
            self.counters.content_read_bytes += len;
            let payload = match retry_call(retry_attempts, retry_backoff, &mut self.counters.retries, || {
                self.backend.put(&key, &bytes)
            }) {
                Ok(()) => bytes,
                Err(error) => {
                    self.counters.fail(Phase::Content);
                    self.phase = Phase::Idle;
                    return Ok(PublishOutcome::Failed {
                        phase: Phase::Content.as_str(),
                        message: error.to_string(),
                    });
                }
            };
            self.mark_durable(digest);
            self.counters.objects_chunks += 1;
            self.counters.bytes_chunks += payload.len() as u64;
            if content.acknowledge(&digest, 0).is_err() {
                // Advisory only: the kernel keeps the digest PENDING and a
                // later record re-sends it; content PUT stays idempotent.
                self.counters.content_acks_failed += 1;
            }
        }
        self.counters.content_pending_chunks = 0;
        self.counters.content_pending_bytes = 0;

        // A later baseline between content and the pointer invalidates the
        // cut (the kernel epoch may have changed underneath us).
        if cut.export_epoch != self.export_epoch {
            self.drop_cut(&cut, "stale_epoch");
            self.phase = Phase::Idle;
            return Ok(PublishOutcome::CutInvalid("stale-epoch"));
        }

        // Phase 2: segments.
        self.phase = Phase::Segments;
        let batches = segment_batches(&self.mirror, self.config.segment_inodes);
        let mut segments: Vec<SegmentRef> = Vec::with_capacity(batches.len());
        for (first, count) in batches {
            let (payload, segment) = encode_segment(
                &self.mirror,
                first,
                count,
                cut.generation,
                self.config.metadata_limit,
            )?;
            let key = segment_key(&segment.digest);
            let exists = match self.backend.exists(&key) {
                Ok(exists) => exists,
                Err(error) => {
                    self.counters.fail(Phase::Segments);
                    self.phase = Phase::Idle;
                    return Ok(PublishOutcome::Failed {
                        phase: Phase::Segments.as_str(),
                        message: error.to_string(),
                    });
                }
            };
            if exists {
                self.counters.segments_reused += 1;
            } else {
                match retry_call(retry_attempts, retry_backoff, &mut self.counters.retries, || {
                    self.backend.put(&key, &payload)
                }) {
                    Ok(()) => {
                        self.counters.objects_segments += 1;
                        self.counters.bytes_segments += payload.len() as u64;
                    }
                    Err(error) => {
                        self.counters.fail(Phase::Segments);
                        self.phase = Phase::Idle;
                        return Ok(PublishOutcome::Failed {
                            phase: Phase::Segments.as_str(),
                            message: error.to_string(),
                        });
                    }
                }
            }
            segments.push(segment);
        }

        // Phase 3: manifest.
        self.phase = Phase::Manifest;
        let snapshots = self
            .mirror
            .snapshots()
            .iter()
            .map(|(name, entry)| (name.clone(), snapshot_manifest(name, entry, cut.generation)))
            .collect::<BTreeMap<_, _>>();
        let mut manifest = KepManifest::new(
            fence_generation,
            self.epoch,
            cut.generation,
            cut.seq,
            self.mirror.next_ino().max(ROOT_INO + 1),
            KepLayout {
                tree_gran: self.config.tree_gran,
                layout_epoch: self.config.layout_epoch,
                record_version: KEP_RECORD_VERSION,
            },
            segments,
            snapshots,
        );
        manifest.kernel_export_epoch = self.kernel_export_epoch;
        let manifest_bytes = manifest.encode(self.config.metadata_limit)?;
        let manifest_digest = sha256_hex(&manifest_bytes);
        let manifest_key = format!("metadata/{manifest_digest}");
        match retry_call(retry_attempts, retry_backoff, &mut self.counters.retries, || {
            self.backend.put(&manifest_key, &manifest_bytes)
        }) {
            Ok(()) => {
                self.counters.objects_manifests += 1;
                self.counters.bytes_manifests += manifest_bytes.len() as u64;
            }
            Err(error) => {
                self.counters.fail(Phase::Manifest);
                self.phase = Phase::Idle;
                return Ok(PublishOutcome::Failed {
                    phase: Phase::Manifest.as_str(),
                    message: error.to_string(),
                });
            }
        }

        #[cfg(test)]
        if let Some(mut hook) = self.pre_pointer_hook.take() {
            hook(self);
        }

        // A baseline that arrived while the manifest was being written makes
        // this cut stale; the pointer must not move (KEP epoch rule).
        if cut.export_epoch != self.export_epoch {
            self.drop_cut(&cut, "stale_epoch");
            self.phase = Phase::Idle;
            return Ok(PublishOutcome::CutInvalid("stale-epoch"));
        }

        // Phase 4: fenced pointer CAS (RootFencer owns If-Match/If-None-Match
        // and the generation floor; the epoch rules above are the KEP half).
        self.phase = Phase::Pointer;
        match self
            .fence
            .publish(&manifest_digest, fence_generation, self.config.metadata_limit)
        {
            Ok(()) => {}
            Err(error) if matches!(error.code, libc::ESTALE | libc::EEXIST) => {
                self.counters.conflicts = self
                    .counters
                    .conflicts
                    .max(self.fence.counters().conflicts.load(std::sync::atomic::Ordering::Relaxed));
                self.counters.fenced = self
                    .counters
                    .fenced
                    .max(self.fence.counters().fenced.load(std::sync::atomic::Ordering::Relaxed));
                self.drop_cut(&cut, "stale_epoch");
                self.phase = Phase::Idle;
                return Ok(PublishOutcome::FencedOut(error.to_string()));
            }
            Err(error) => {
                self.counters.fail(Phase::Pointer);
                self.phase = Phase::Idle;
                return Ok(PublishOutcome::Failed {
                    phase: Phase::Pointer.as_str(),
                    message: error.to_string(),
                });
            }
        }

        // Read-back: the pointer must name this manifest and the object must
        // still hash to its content address. Never report a partial
        // generation as current.
        if let Err(error) = self.verify_readback(&manifest_digest, &manifest) {
            self.counters.readback_failures += 1;
            self.counters.fail(Phase::Pointer);
            self.phase = Phase::Idle;
            return Ok(PublishOutcome::Failed {
                phase: Phase::Pointer.as_str(),
                message: error.to_string(),
            });
        }

        let ns = now_ns();
        self.published = Some(Published {
            epoch: self.epoch,
            export_epoch: self.export_epoch,
            generation: fence_generation,
            export_generation: cut.generation,
            manifest: manifest_digest.clone(),
            ns,
        });
        self.counters.publish_count += 1;
        self.counters.publish_generation = fence_generation;
        self.counters.publish_export_generation = cut.generation;
        self.counters.publish_manifest = manifest_digest.clone();
        self.counters.publish_ns = ns;
        self.counters.publish_lag_ms = 0;
        self.counters.conflicts = self
            .counters
            .conflicts
            .max(self.fence.counters().conflicts.load(std::sync::atomic::Ordering::Relaxed));
        self.cuts.retain(|pending| pending.seq > cut.seq);
        self.blocked_until_dirty = false;
        self.phase = Phase::Idle;
        Ok(PublishOutcome::Published {
            generation: fence_generation,
            export_generation: cut.generation,
            manifest: manifest_digest,
        })
    }

    fn verify_readback(&self, digest: &str, manifest: &KepManifest) -> Result<()> {
        let pointer = self.backend.get(POINTER_KEY, POINTER_LIMIT)?;
        if pointer != digest.as_bytes() {
            return Err(Error::new(
                libc::EIO,
                "metadata/current does not name the published manifest",
            ));
        }
        let bytes = self
            .backend
            .get(&format!("metadata/{digest}"), self.config.metadata_limit)?;
        if sha256_hex(&bytes) != digest {
            return Err(Error::new(
                libc::EIO,
                "published manifest does not match its content address",
            ));
        }
        let decoded = KepManifest::decode(&bytes, self.config.metadata_limit)?;
        if decoded.generation != manifest.generation
            || decoded.epoch != manifest.epoch
            || decoded.export_generation != manifest.export_generation
        {
            return Err(Error::new(
                libc::EIO,
                "published manifest read-back disagrees with the published generation",
            ));
        }
        for segment in &decoded.inodes {
            let key = segment_key(&segment.digest);
            if !self.backend.exists(&key)? {
                return Err(Error::new(
                    libc::EIO,
                    format!("published manifest references missing segment {key}"),
                ));
            }
            if self.config.deep_verify {
                let payload = self.backend.get(&key, self.config.metadata_limit)?;
                if sha256_hex(&payload) != segment.digest {
                    return Err(Error::new(
                        libc::EIO,
                        format!("published segment {key} does not match its content address"),
                    ));
                }
            }
        }
        Ok(())
    }

    /// Status snapshot (design appendix B subset; the exporter binary adds
    /// its loop counters).
    pub fn status_json(&self) -> serde_json::Value {
        let fencing = self.fence.status();
        serde_json::json!({
            "export_epoch": self.export_epoch,
            "fence_epoch": self.epoch,
            "export_applied_seq": self.counters.applied_seq,
            "kernel_generation": self.counters.kernel_generation,
            "mirror_inodes": self.mirror.inode_count(),
            "mirror_snapshots": self.mirror.snapshots().len(),
            "baseline_done": self.mirror.baseline_done(),
            "export_records_total": self.counters.exported_records,
            "export_bytes_total": self.counters.exported_bytes,
            "export_baseline_required_total": self.counters.baseline_required,
            "export_cursor_expired_total": self.counters.cursor_expired,
            "content_pending_chunks": self.counters.content_pending_chunks,
            "content_pending_bytes": self.counters.content_pending_bytes,
            "content_read_missing_total": self.counters.content_read_missing,
            "content_read_bytes_total": self.counters.content_read_bytes,
            "content_ack_failures_total": self.counters.content_acks_failed,
            "publish_generation": self.counters.publish_generation,
            "publish_export_generation": self.counters.publish_export_generation,
            "publish_manifest": self.counters.publish_manifest,
            "publish_ns": self.counters.publish_ns,
            "publish_lag_ms": self.counters.publish_lag_ms,
            "publish_phase": self.phase.as_str(),
            "publish_count": self.counters.publish_count,
            "publish_conflicts_total": fencing.conflicts.max(self.counters.conflicts),
            "publish_fenced_total": fencing.fenced.max(self.counters.fenced),
            "publish_retry_total": self.counters.retries,
            "publish_readback_failures_total": self.counters.readback_failures,
            "publish_cut_drops_total": {
                "stale_epoch": self.counters.cut_drops_stale_epoch,
                "invalid_content": self.counters.cut_drops_invalid_content,
                "overflow": self.counters.cut_drops_overflow,
            },
            "publish_objects_total": {
                "chunk": self.counters.objects_chunks,
                "segment": self.counters.objects_segments,
                "manifest": self.counters.objects_manifests,
            },
            "publish_bytes_total": {
                "chunk": self.counters.bytes_chunks,
                "segment": self.counters.bytes_segments,
                "manifest": self.counters.bytes_manifests,
            },
            "publish_segments_reused_total": self.counters.segments_reused,
            "publish_failures_total": self.counters.failures.iter()
                .map(|(phase, count)| (phase.to_string(), serde_json::json!(count)))
                .collect::<serde_json::Map<String, serde_json::Value>>(),
            "fencing": {
                "capability": fencing.capability.map(|cap| cap.as_str()),
                "conflicts": fencing.conflicts,
                "fenced": fencing.fenced,
                "fallback_unconditional": fencing.fallback_unconditional,
                "violations": fencing.violations,
            },
            "pending_cuts": self.cuts.len(),
            "blocked_until_dirty": self.blocked_until_dirty,
        })
    }

    /// Prometheus text for the exporter's own counters. Per-bucket S3
    /// counters come from `Backend::append_metrics`.
    pub fn metrics_text(&self) -> String {
        let mut out = String::new();
        use std::fmt::Write;
        let _ = writeln!(out, "dtfs_kep_export_records_total {}", self.counters.exported_records);
        let _ = writeln!(out, "dtfs_kep_export_bytes_total {}", self.counters.exported_bytes);
        let _ = writeln!(out, "dtfs_kep_export_epoch {}", self.export_epoch);
        let _ = writeln!(out, "dtfs_kep_applied_seq {}", self.counters.applied_seq);
        let _ = writeln!(out, "dtfs_kep_kernel_generation {}", self.counters.kernel_generation);
        let _ = writeln!(out, "dtfs_kep_baseline_required_total {}", self.counters.baseline_required);
        let _ = writeln!(out, "dtfs_kep_cursor_expired_total {}", self.counters.cursor_expired);
        let _ = writeln!(out, "dtfs_kep_content_pending_chunks {}", self.counters.content_pending_chunks);
        let _ = writeln!(out, "dtfs_kep_content_pending_bytes {}", self.counters.content_pending_bytes);
        let _ = writeln!(out, "dtfs_kep_content_read_missing_total {}", self.counters.content_read_missing);
        let _ = writeln!(out, "dtfs_kep_content_read_bytes_total {}", self.counters.content_read_bytes);
        let _ = writeln!(out, "dtfs_kep_publish_generation {}", self.counters.publish_generation);
        let _ = writeln!(out, "dtfs_kep_publish_export_generation {}", self.counters.publish_export_generation);
        let _ = writeln!(out, "dtfs_kep_publish_manifest_present {}", u8::from(!self.counters.publish_manifest.is_empty()));
        let _ = writeln!(out, "dtfs_kep_publish_ns {}", self.counters.publish_ns);
        let _ = writeln!(out, "dtfs_kep_publish_conflicts_total {}", self.counters.conflicts);
        let _ = writeln!(out, "dtfs_kep_publish_fenced_total {}", self.counters.fenced);
        let _ = writeln!(out, "dtfs_kep_publish_retries_total {}", self.counters.retries);
        let _ = writeln!(out, "dtfs_kep_publish_cut_drops_total{{reason=\"stale_epoch\"}} {}", self.counters.cut_drops_stale_epoch);
        let _ = writeln!(out, "dtfs_kep_publish_cut_drops_total{{reason=\"invalid_content\"}} {}", self.counters.cut_drops_invalid_content);
        let _ = writeln!(out, "dtfs_kep_publish_cut_drops_total{{reason=\"overflow\"}} {}", self.counters.cut_drops_overflow);
        let _ = writeln!(out, "dtfs_kep_publish_objects_total{{kind=\"chunk\"}} {}", self.counters.objects_chunks);
        let _ = writeln!(out, "dtfs_kep_publish_objects_total{{kind=\"segment\"}} {}", self.counters.objects_segments);
        let _ = writeln!(out, "dtfs_kep_publish_objects_total{{kind=\"manifest\"}} {}", self.counters.objects_manifests);
        let _ = writeln!(out, "dtfs_kep_publish_bytes_total{{kind=\"chunk\"}} {}", self.counters.bytes_chunks);
        let _ = writeln!(out, "dtfs_kep_publish_bytes_total{{kind=\"segment\"}} {}", self.counters.bytes_segments);
        let _ = writeln!(out, "dtfs_kep_publish_bytes_total{{kind=\"manifest\"}} {}", self.counters.bytes_manifests);
        let _ = writeln!(out, "dtfs_kep_publish_segments_reused_total {}", self.counters.segments_reused);
        let _ = writeln!(out, "dtfs_kep_publish_readback_failures_total {}", self.counters.readback_failures);
        for (phase, count) in &self.counters.failures {
            let _ = writeln!(out, "dtfs_kep_publish_failures_total{{phase=\"{phase}\"}} {count}");
        }
        let _ = writeln!(out, "dtfs_kep_fencing_capability{{mode=\"{}\"}} 1", self.fence.status().capability.map_or("unknown", |cap| cap.as_str()));
        self.backend.append_metrics(&mut out);
        out
    }
}

fn retry_call<T>(
    attempts: u32,
    backoff: Duration,
    retries: &mut u64,
    mut op: impl FnMut() -> Result<T>,
) -> Result<T> {
    let mut last = None;
    for attempt in 0..=attempts {
        match op() {
            Ok(value) => return Ok(value),
            Err(error)
                if matches!(
                    error.code,
                    libc::EACCES
                        | libc::EINVAL
                        | libc::EFBIG
                        | libc::ENOENT
                        | libc::ENODATA
                        | libc::ENOTSUP
                ) =>
            {
                return Err(error)
            }
            Err(error) => {
                last = Some(error);
                if attempt < attempts {
                    *retries += 1;
                    if !backoff.is_zero() {
                        std::thread::sleep(backoff.saturating_mul(attempt + 1));
                    }
                }
            }
        }
    }
    Err(last.expect("at least one attempt"))
}

/// Drive the export loop: parse/apply records, ack the cursor, publish cuts.
///
/// Publish is attempted immediately after a CUT record and again on idle.
/// `-ENODATA` (cursor expired / baseline required) re-requests a baseline.
pub fn run_export_loop<S: ExportSource>(
    source: &mut S,
    publisher: &mut KepPublisher,
    options: &LoopOptions,
) -> Result<LoopReport> {
    run_export_loop_with(source, publisher, options, &mut |_, _| Ok(()))
}

/// Same loop with a per-step observer (used by the exporter binary to write
/// status/metrics files and the write-ahead epoch floor).
pub fn run_export_loop_with<S: ExportSource, F: FnMut(&KepPublisher, &LoopReport) -> Result<()>>(
    source: &mut S,
    publisher: &mut KepPublisher,
    options: &LoopOptions,
    observer: &mut F,
) -> Result<LoopReport> {
    let mut report = LoopReport::default();
    let mut failures = 0u32;
    let mut records_since_ack = 0u64;
    let mut last_ack = 0u64;
    let started = std::time::Instant::now();
    loop {
        if let Some(barrier) = &options.barrier {
            let watermark = barrier_watermark(publisher, barrier.mode);
            if watermark >= barrier.generation {
                return Ok(report);
            }
            if started.elapsed() >= barrier.timeout {
                return Err(Error::new(
                    libc::EAGAIN,
                    format!(
                        "publish barrier timed out: {} generation {watermark} < {} after {:?}",
                        match barrier.mode {
                            BarrierMode::Exported => "exported",
                            BarrierMode::Published => "published",
                        },
                        barrier.generation,
                        barrier.timeout
                    ),
                ));
            }
        }
        let step = match source.next_step() {
            Ok(step) => step,
            Err(error) if error.code == libc::ENODATA => {
                // Cursor expired / baseline required. The kernel will start
                // a fresh baseline; the mirror stays invalid until EPOCH.
                report.baseline_required += 1;
                publisher.note_baseline_required();
                source.request_baseline()?;
                observer(publisher, &report)?;
                continue;
            }
            Err(error) => return Err(error),
        };
        match step {
            StreamStep::Record(bytes) => {
                publisher.note_export_bytes(bytes.len());
                let record = Record::parse(&bytes)?;
                let cut = publisher.apply_record(&record)?;
                report.records += 1;
                records_since_ack += 1;
                if records_since_ack >= options.ack_batch.max(1) {
                    records_since_ack = 0;
                    let cursor = publisher.applied_seq();
                    if cursor > last_ack {
                        source.ack_cursor(cursor)?;
                        last_ack = cursor;
                    }
                }
                if cut.is_some() {
                    match publisher.publish_latest(source)? {
                        PublishOutcome::Published { .. } => {
                            report.published += 1;
                            failures = 0;
                        }
                        PublishOutcome::CutInvalid(_) => report.cut_drops += 1,
                        PublishOutcome::FencedOut(_) => {
                            report.cut_drops += 1;
                        }
                        PublishOutcome::NoCut | PublishOutcome::NotReady(_) => {}
                        PublishOutcome::Failed { phase, message } => {
                            failures += 1;
                            if options.max_consecutive_failures > 0
                                && failures > options.max_consecutive_failures
                            {
                                return Err(Error::new(
                                    libc::EIO,
                                    format!(
                                        "publisher failed {failures} consecutive times at {phase}: {message}"
                                    ),
                                ));
                            }
                            if !options.failure_backoff.is_zero() {
                                std::thread::sleep(options.failure_backoff);
                            }
                        }
                    }
                }
                observer(publisher, &report)?;
                if options.record_limit > 0 && report.records >= options.record_limit {
                    let cursor = publisher.applied_seq();
                    if cursor > last_ack {
                        source.ack_cursor(cursor)?;
                    }
                    return Ok(report);
                }
            }
            StreamStep::Idle => {
                let cursor = publisher.applied_seq();
                if cursor > last_ack {
                    source.ack_cursor(cursor)?;
                    last_ack = cursor;
                }
                match publisher.publish_latest(source)? {
                    PublishOutcome::Published { .. } => {
                        report.published += 1;
                        failures = 0;
                    }
                    PublishOutcome::CutInvalid(_) => report.cut_drops += 1,
                    PublishOutcome::FencedOut(_) => {
                        report.cut_drops += 1;
                    }
                    PublishOutcome::NoCut | PublishOutcome::NotReady(_) => {}
                    PublishOutcome::Failed { phase, message } => {
                        failures += 1;
                        if options.max_consecutive_failures > 0
                            && failures > options.max_consecutive_failures
                        {
                            return Err(Error::new(
                                libc::EIO,
                                format!(
                                    "publisher failed {failures} consecutive times at {phase}: {message}"
                                ),
                            ));
                        }
                        if !options.failure_backoff.is_zero() {
                            std::thread::sleep(options.failure_backoff);
                        }
                    }
                }
                observer(publisher, &report)?;
                if options.publish_limit > 0 && report.published >= options.publish_limit {
                    return Ok(report);
                }
                if !options.idle_sleep.is_zero() {
                    std::thread::sleep(options.idle_sleep);
                }
            }
            StreamStep::End => {
                let cursor = publisher.applied_seq();
                if cursor > last_ack {
                    source.ack_cursor(cursor)?;
                }
                if options.publish_limit > 0 && report.published < options.publish_limit {
                    return Err(Error::new(
                        libc::ENODATA,
                        format!(
                            "stream ended after {} published generations (wanted {})",
                            report.published, options.publish_limit
                        ),
                    ));
                }
                return Ok(report);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bos::{route::BucketRole, BucketEntry, MultiBucketBackend};
    use crate::kep::mirror::{KIND_DIR, KIND_REG};
    use crate::kep::record::*;
    use crate::storage::FileBackend;
    use sha2::{Digest, Sha256};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Mutex;

    static SERIAL: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "dtfs-kep-publish-{tag}-{}-{}",
            std::process::id(),
            SERIAL.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn five_bucket(dir: &std::path::Path) -> Arc<MultiBucketBackend> {
        let entries = (0..5)
            .map(|index| BucketEntry {
                role: if index == 0 {
                    BucketRole::Metadata
                } else {
                    BucketRole::Data
                },
                prefix: "dtfs/test".into(),
                backend: Arc::new(FileBackend::new(dir.join(format!("b{index}"))).unwrap())
                    as Arc<dyn Backend>,
            })
            .collect();
        Arc::new(MultiBucketBackend::new(entries).unwrap())
    }

    fn sha256(bytes: &[u8]) -> [u8; 32] {
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&Sha256::digest(bytes));
        digest
    }

    #[derive(Clone, Default)]
    struct FakeContent {
        objects: BTreeMap<[u8; 32], Vec<u8>>,
        missing: BTreeSet<[u8; 32]>,
        acks: Vec<([u8; 32], i32)>,
        reads: u64,
    }

    impl FakeContent {
        fn add(&mut self, bytes: &[u8]) -> [u8; 32] {
            let digest = sha256(bytes);
            self.objects.insert(digest, bytes.to_vec());
            digest
        }
    }

    impl ContentSource for FakeContent {
        fn read_content(&mut self, _cid: u64, digest: &[u8; 32], _len: u64) -> Result<Vec<u8>> {
            self.reads += 1;
            if self.missing.contains(digest) {
                return Err(Error::new(libc::ENODATA, "chunk was released"));
            }
            self.objects
                .get(digest)
                .cloned()
                .ok_or_else(|| Error::new(libc::ENODATA, "unknown chunk"))
        }

        fn acknowledge(&mut self, digest: &[u8; 32], status: i32) -> Result<()> {
            self.acks.push((*digest, status));
            Ok(())
        }
    }

    struct Fixture {
        records: Vec<Vec<u8>>,
        content: FakeContent,
    }

    fn file_fixture(files: &[(&str, &[u8])], generation: u64, with_cut: bool) -> Fixture {
        let mut content = FakeContent::default();
        let mut records = Vec::new();
        let mut seq = 0u64;
        let mut push = |record: Vec<u8>| {
            seq += 1;
            let _ = seq;
            records.push(record)
        };
        push(encode_epoch(
            FLAG_BASELINE_CONTEXT,
            1,
            generation,
            &EpochBody {
                basis: Basis::Fresh,
                tree_gran: 1 << 20,
                layout_epoch: 0,
                next_ino: files.len() as u64 + 2,
            },
        ));
        push(encode_node(
            FLAG_BASELINE_CONTEXT,
            2,
            generation,
            1,
            &NodeBody {
                kind: KIND_DIR,
                mode: 0o755,
                nlink: 2,
                parent: 1,
                generation: 1,
                ..NodeBody::default()
            },
        ));
        for (i, (name, _)) in files.iter().enumerate() {
            push(encode_dirent_add(
                FLAG_BASELINE_CONTEXT,
                3 + i as u64,
                generation,
                1,
                &DirentBody {
                    child_ino: i as u64 + 2,
                    cookie: 0,
                    dir_generation: 1,
                    name: name.as_bytes().to_vec(),
                },
            ));
        }
        let base = 3 + files.len() as u64;
        for (i, (_, data)) in files.iter().enumerate() {
            push(encode_node(
                FLAG_BASELINE_CONTEXT,
                base + 2 * i as u64,
                generation,
                i as u64 + 2,
                &NodeBody {
                    kind: KIND_REG,
                    mode: 0o644,
                    nlink: 1,
                    parent: 1,
                    size: data.len() as u64,
                    generation: 1,
                    ..NodeBody::default()
                },
            ));
            let digest = content.add(data);
            push(encode_extent(
                base + 2 * i as u64 + 1,
                generation,
                i as u64 + 2,
                0,
                &ExtentBody {
                    cid: 100 + i as u64,
                    len: data.len() as u64,
                    digest,
                    pending: true,
                    last: true,
                },
            ));
        }
        let tail = base + 2 * files.len() as u64;
        push(encode_snap(
            FLAG_SNAP_REGISTRY,
            tail,
            generation,
            &SnapBody {
                op: SNAP_MARK,
                uid: 0,
                root_ino: 0,
                created_ns: 0,
                inodes: 0,
                name: Vec::new(),
            },
        ));
        push(encode_baseline_end(
            tail + 1,
            generation,
            files.len() as u64 + 2,
            files.len() as u64 + 1,
        ));
        if with_cut {
            push(encode_cut(tail + 2, generation, generation));
        }
        Fixture { records, content }
    }

    fn config(fresh_init: bool) -> PublishConfig {
        PublishConfig {
            fresh_init,
            retry_backoff: Duration::ZERO,
            ..PublishConfig::default()
        }
    }

    fn publisher(backend: Arc<dyn Backend>, fresh_init: bool) -> KepPublisher {
        KepPublisher::new(backend, FenceConfig::default(), config(fresh_init), 0).unwrap()
    }

    fn apply_all(publisher: &mut KepPublisher, records: &[Vec<u8>]) {
        for bytes in records {
            let record = Record::parse(bytes).unwrap();
            publisher.apply_record(&record).unwrap();
        }
    }

    fn store_kep_root(
        backend: &dyn Backend,
        generation: u64,
        export_generation: u64,
        epoch: u64,
    ) -> String {
        let manifest = KepManifest::new(
            generation,
            epoch,
            export_generation,
            1,
            2,
            KepLayout {
                tree_gran: 1 << 20,
                layout_epoch: 0,
                record_version: 1,
            },
            Vec::new(),
            BTreeMap::new(),
        );
        let bytes = manifest.encode(1 << 20).unwrap();
        let digest = sha256_hex(&bytes);
        backend.put(&format!("metadata/{digest}"), &bytes).unwrap();
        digest
    }

    fn buffer_hex(bytes: &[u8]) -> String {
        hex::encode(bytes)
    }

    #[test]
    fn publishes_a_genesis_generation_and_verifies_read_back() {
        let dir = temp_dir("genesis");
        let backend = five_bucket(&dir);
        let mut publisher = publisher(backend.clone(), true);
        let fixture = file_fixture(&[("a", b"alpha"), ("b", b"beta-beta")], 5, true);
        apply_all(&mut publisher, &fixture.records);
        let mut content = fixture.content.clone();
        let (generation, manifest) = match publisher.publish_latest(&mut content).unwrap() {
            PublishOutcome::Published {
                generation,
                export_generation,
                manifest,
            } => {
                assert_eq!(export_generation, 5);
                (generation, manifest)
            }
            other => panic!("expected a publication, got {other:?}"),
        };
        assert_eq!(generation, 5);
        assert_eq!(publisher.epoch(), 1);
        // Pointer names the manifest; read-back decodes cleanly.
        let pointer = backend.get(POINTER_KEY, POINTER_LIMIT).unwrap();
        assert_eq!(pointer, manifest.as_bytes());
        let root_bytes = backend
            .get(&format!("metadata/{manifest}"), 1 << 20)
            .unwrap();
        assert_eq!(sha256_hex(&root_bytes), manifest);
        let root = decode_root(&root_bytes, 1 << 20).unwrap();
        assert_eq!(root.epoch, 1);
        assert_eq!(root.export_generation, 5);
        assert_eq!(root.generation, generation);
        assert!(!root.inodes.is_empty());
        for segment in &root.inodes {
            assert!(backend.exists(&segment_key(&segment.digest)).unwrap());
        }
        // Content objects are routed to the data buckets with the frozen
        // fnv1a32 contract.
        for data in [b"alpha".as_slice(), b"beta-beta".as_slice()] {
            let hex_digest = buffer_hex(&sha256(data));
            let key = format!("chunks/{hex_digest}");
            let index = backend.route_index(&key).unwrap();
            assert!(index >= 1 && index < 5);
            assert!(
                dir.join(format!("b{index}")).join(&key).is_file(),
                "chunk must live in routed bucket {index}"
            );
        }
        // Kernel durability acks were sent for both chunks.
        assert_eq!(content.acks.len(), 2);
        assert!(content.acks.iter().all(|(_, status)| *status == 0));
        let status = publisher.status_json();
        assert_eq!(status["publish_generation"], generation);
        assert_eq!(status["baseline_done"], true);
        assert_eq!(status["publish_objects_total"]["chunk"], 2);
        let metrics = publisher.metrics_text();
        assert!(metrics.contains("dtfs_kep_publish_generation 5"));
        // An older cut cannot regress the durable generation.
        publisher.cuts.push_back(Cut {
            export_epoch: publisher.export_epoch(),
            generation: 5,
            seq: u64::MAX - 1,
        });
        assert_eq!(
            publisher.publish_latest(&mut content).unwrap(),
            PublishOutcome::NoCut,
            "an equal-generation retry is a no-op"
        );
        publisher.cuts.push_back(Cut {
            export_epoch: publisher.export_epoch(),
            generation: 4,
            seq: u64::MAX,
        });
        assert!(matches!(
            publisher.publish_latest(&mut content).unwrap(),
            PublishOutcome::FencedOut(_)
        ));
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn content_and_segments_are_idempotent_and_reused() {
        let dir = temp_dir("idem");
        let backend = five_bucket(&dir);
        let mut publisher = publisher(backend.clone(), true);
        let fixture = file_fixture(&[("a", b"same")], 4, true);
        apply_all(&mut publisher, &fixture.records);
        let mut content = fixture.content.clone();
        assert!(matches!(
            publisher.publish_latest(&mut content).unwrap(),
            PublishOutcome::Published { .. }
        ));
        // Re-baseline with the same content, a newer cut generation: segment
        // objects dedup and no chunk is read again.
        let second = file_fixture(&[("a", b"same")], 6, true);
        apply_all(&mut publisher, &second.records);
        let mut content2 = second.content.clone();
        match publisher.publish_latest(&mut content2).unwrap() {
            PublishOutcome::Published { export_generation, .. } => assert_eq!(export_generation, 6),
            other => panic!("expected publish, got {other:?}"),
        }
        assert_eq!(content2.reads, 0, "durable content must not be re-read");
        assert_eq!(publisher.counters().segments_reused, 1);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn publishes_only_at_a_formed_cut() {
        let dir = temp_dir("nocut");
        let backend = five_bucket(&dir);
        let mut publisher = publisher(backend.clone(), true);
        let fixture = file_fixture(&[("a", b"alpha")], 6, false);
        apply_all(&mut publisher, &fixture.records);
        let mut content = fixture.content.clone();
        assert_eq!(publisher.publish_latest(&mut content).unwrap(), PublishOutcome::NoCut);
        assert_eq!(
            backend.get(POINTER_KEY, POINTER_LIMIT).unwrap_err().code,
            libc::ENOENT
        );
        let next = fixture.records.len() as u64 + 1;
        apply_all(&mut publisher, &[encode_cut(next, 6, 6)]);
        match publisher.publish_latest(&mut content).unwrap() {
            PublishOutcome::Published { export_generation, .. } => assert_eq!(export_generation, 6),
            other => panic!("expected publish, got {other:?}"),
        }
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn a_baseline_during_publication_invalidates_the_stale_cut() {
        let dir = temp_dir("stale-epoch");
        let backend = five_bucket(&dir);
        let mut publisher = publisher(backend.clone(), true);
        let fixture = file_fixture(&[("a", b"alpha")], 5, true);
        apply_all(&mut publisher, &fixture.records);
        let mut content = fixture.content.clone();
        let new_baseline = encode_epoch(
            FLAG_BASELINE_CONTEXT,
            500,
            6,
            &EpochBody {
                basis: Basis::Fresh,
                tree_gran: 1 << 20,
                layout_epoch: 0,
                next_ino: 3,
            },
        );
        publisher.pre_pointer_hook = Some(Box::new(move |publisher: &mut KepPublisher| {
            let record = Record::parse(&new_baseline).unwrap();
            publisher.apply_record(&record).unwrap();
        }));
        assert_eq!(
            publisher.publish_latest(&mut content).unwrap(),
            PublishOutcome::CutInvalid("stale-epoch")
        );
        assert_eq!(publisher.export_epoch(), 2);
        assert_eq!(publisher.epoch(), 1, "the fencing epoch is per incarnation");
        assert_eq!(
            backend.get(POINTER_KEY, POINTER_LIMIT).unwrap_err().code,
            libc::ENOENT,
            "a stale cut never moves the pointer"
        );
        assert!(publisher.counters().cut_drops_stale_epoch >= 1);
        std::fs::remove_dir_all(dir).ok();
    }

    /// Backend wrapper that plants a competing durable root just before the
    /// first conditional pointer write (CAS race), and optionally steals the
    /// pointer after a successful move (read-back injection).
    struct PlantBackend {
        inner: Arc<dyn Backend>,
        plant: Mutex<Option<String>>,
        steal: Mutex<Option<String>>,
    }

    impl PlantBackend {
        fn new(inner: Arc<dyn Backend>, plant: Option<String>, steal: Option<String>) -> Arc<Self> {
            Arc::new(Self {
                inner,
                plant: Mutex::new(plant),
                steal: Mutex::new(steal),
            })
        }
    }

    impl Backend for PlantBackend {
        fn get(&self, key: &str, max: usize) -> Result<Vec<u8>> {
            self.inner.get(key, max)
        }
        fn get_range(&self, key: &str, offset: u64, len: usize) -> Result<Vec<u8>> {
            self.inner.get_range(key, offset, len)
        }
        fn get_prefix(&self, key: &str, len: usize) -> Result<Vec<u8>> {
            self.inner.get_prefix(key, len)
        }
        fn put(&self, key: &str, value: &[u8]) -> Result<()> {
            self.inner.put(key, value)
        }
        fn put_owned(&self, key: &str, value: Vec<u8>) -> Result<()> {
            self.inner.put_owned(key, value)
        }
        fn put_shared(&self, key: &str, value: Arc<Vec<u8>>) -> Result<()> {
            self.inner.put_shared(key, value)
        }
        fn exists(&self, key: &str) -> Result<bool> {
            self.inner.exists(key)
        }
        fn list_prefix(&self, prefix: &str) -> Result<Vec<String>> {
            self.inner.list_prefix(prefix)
        }
        fn delete_batch(&self, keys: &[String]) -> Result<()> {
            self.inner.delete_batch(keys)
        }
        fn get_versioned(&self, key: &str, max: usize) -> Result<(Vec<u8>, Option<crate::storage::ObjectVersion>)> {
            self.inner.get_versioned(key, max)
        }
        fn put_conditional(
            &self,
            key: &str,
            value: Vec<u8>,
            precondition: crate::storage::PutPrecondition<'_>,
        ) -> Result<crate::storage::ConditionalPut> {
            if key == POINTER_KEY {
                let plant = self.plant.lock().unwrap().take();
                if let Some(winner) = plant {
                    self.inner.put(POINTER_KEY, winner.as_bytes())?;
                }
            }
            let outcome = self.inner.put_conditional(key, value, precondition)?;
            if key == POINTER_KEY
                && matches!(&outcome, crate::storage::ConditionalPut::Stored(_))
            {
                let steal = self.steal.lock().unwrap().take();
                if let Some(stolen) = steal {
                    self.inner.put(POINTER_KEY, stolen.as_bytes())?;
                }
            }
            Ok(outcome)
        }
        fn append_metrics(&self, out: &mut String) {
            self.inner.append_metrics(out)
        }
        fn name(&self) -> &str {
            "plant"
        }
    }

    #[test]
    fn a_lost_cas_race_retries_against_an_older_winner() {
        let dir = temp_dir("cas-older");
        let files = five_bucket(&dir);
        let winner = store_kep_root(files.as_ref(), 3, 3, 1);
        let backend = PlantBackend::new(files.clone(), Some(winner), None);
        let mut publisher = publisher(backend.clone(), true);
        let fixture = file_fixture(&[("a", b"alpha")], 5, true);
        apply_all(&mut publisher, &fixture.records);
        let mut content = fixture.content.clone();
        match publisher.publish_latest(&mut content).unwrap() {
            PublishOutcome::Published { generation, .. } => assert_eq!(generation, 5),
            other => panic!("expected publish, got {other:?}"),
        }
        assert!(publisher.fencing_status().conflicts >= 1);
        let pointer = files.get(POINTER_KEY, POINTER_LIMIT).unwrap();
        assert_eq!(pointer, publisher.published().unwrap().manifest.as_bytes());
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn a_newer_competing_root_fences_the_publication() {
        let dir = temp_dir("cas-newer");
        let files = five_bucket(&dir);
        let winner = store_kep_root(files.as_ref(), 9, 9, 1);
        let backend = PlantBackend::new(files.clone(), Some(winner.clone()), None);
        let mut publisher = publisher(backend.clone(), true);
        let fixture = file_fixture(&[("a", b"alpha")], 5, true);
        apply_all(&mut publisher, &fixture.records);
        let mut content = fixture.content.clone();
        match publisher.publish_latest(&mut content).unwrap() {
            PublishOutcome::FencedOut(_) => {}
            other => panic!("expected a fenced publication, got {other:?}"),
        }
        assert_eq!(files.get(POINTER_KEY, POINTER_LIMIT).unwrap(), winner.as_bytes());
        assert!(publisher.published().is_none());
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn read_back_mismatch_is_never_reported_as_published() {
        let dir = temp_dir("readback");
        let files = five_bucket(&dir);
        let stolen = store_kep_root(files.as_ref(), 0, 0, 1);
        let backend = PlantBackend::new(files.clone(), None, Some(stolen));
        let mut publisher = publisher(backend.clone(), true);
        let fixture = file_fixture(&[("a", b"alpha")], 5, true);
        apply_all(&mut publisher, &fixture.records);
        let mut content = fixture.content.clone();
        match publisher.publish_latest(&mut content).unwrap() {
            PublishOutcome::Failed { phase, .. } => assert_eq!(phase, "pointer"),
            other => panic!("expected a failed publication, got {other:?}"),
        }
        assert!(publisher.published().is_none());
        assert_eq!(publisher.counters().readback_failures, 1);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn restart_resumes_from_the_durable_root_and_refuses_regressions() {
        let dir = temp_dir("resume");
        let backend = five_bucket(&dir);
        {
            let mut first = publisher(backend.clone(), true);
            apply_all(&mut first, &file_fixture(&[("a", b"alpha")], 5, true).records);
            let mut content = file_fixture(&[("a", b"alpha")], 5, true).content;
            assert!(matches!(
                first.publish_latest(&mut content).unwrap(),
                PublishOutcome::Published { generation: 5, .. }
            ));
        }
        // Restart: the pointer is the authority. Without --init the fresh
        // basis is fenced; with --init a cross-epoch generation advances.
        {
            let mut second =
                KepPublisher::new(backend.clone(), FenceConfig::default(), config(false), 1)
                    .unwrap();
            assert_eq!(second.published().unwrap().generation, 5);
            apply_all(&mut second, &file_fixture(&[("a", b"alpha")], 8, true).records);
            let mut content = file_fixture(&[("a", b"alpha")], 8, true).content;
            assert!(matches!(
                second.publish_latest(&mut content).unwrap(),
                PublishOutcome::FencedOut(_)
            ));
        }
        {
            let mut third =
                KepPublisher::new(backend.clone(), FenceConfig::default(), config(true), 1).unwrap();
            apply_all(&mut third, &file_fixture(&[("a", b"alpha")], 8, true).records);
            let mut content = file_fixture(&[("a", b"alpha")], 8, true).content;
            match third.publish_latest(&mut content).unwrap() {
                PublishOutcome::Published { generation, .. } => {
                    assert_eq!(generation, 6, "cross-epoch generations stay monotone")
                }
                other => panic!("expected publish, got {other:?}"),
            }
            assert_eq!(third.epoch(), 2);
            // Same epoch, a smaller kernel generation is fenced.
            apply_all(&mut third, &file_fixture(&[("b", b"beta")], 7, true).records);
            let mut content = file_fixture(&[("b", b"beta")], 7, true).content;
            assert!(matches!(
                third.publish_latest(&mut content).unwrap(),
                PublishOutcome::FencedOut(_)
            ));
        }
        // A state-file epoch floor above the pointer prevents epoch rollback.
        {
            let mut fourth =
                KepPublisher::new(backend.clone(), FenceConfig::default(), config(true), 41)
                    .unwrap();
            apply_all(&mut fourth, &file_fixture(&[("a", b"alpha")], 9, true).records);
            let mut content = file_fixture(&[("a", b"alpha")], 9, true).content;
            assert!(matches!(
                fourth.publish_latest(&mut content).unwrap(),
                PublishOutcome::Published { .. }
            ));
            assert_eq!(fourth.epoch(), 42);
        }
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn missing_content_abandons_the_cut_until_new_state_arrives() {
        let dir = temp_dir("missing");
        let backend = five_bucket(&dir);
        let mut publisher = publisher(backend.clone(), true);
        let fixture = file_fixture(&[("a", b"alpha")], 5, true);
        apply_all(&mut publisher, &fixture.records);
        let mut content = fixture.content.clone();
        let gone = sha256(b"alpha");
        content.missing.insert(gone);
        content.objects.remove(&gone);
        assert_eq!(
            publisher.publish_latest(&mut content).unwrap(),
            PublishOutcome::CutInvalid("content-missing")
        );
        assert_eq!(publisher.counters().content_read_missing, 1);
        assert_eq!(publisher.counters().cut_drops_invalid_content, 1);
        assert_eq!(
            backend.get(POINTER_KEY, POINTER_LIMIT).unwrap_err().code,
            libc::ENOENT
        );
        // The kernel re-captures the file with a new chunk; the next cut
        // publishes.
        let new_digest = content.add(b"alpha-v2");
        let seq = 100u64;
        apply_all(
            &mut publisher,
            &[
                encode_node(
                    0,
                    seq,
                    6,
                    2,
                    &NodeBody {
                        kind: KIND_REG,
                        mode: 0o644,
                        nlink: 1,
                        parent: 1,
                        size: 8,
                        generation: 2,
                        ..NodeBody::default()
                    },
                ),
                encode_extent(
                    seq + 1,
                    6,
                    2,
                    0,
                    &ExtentBody {
                        cid: 200,
                        len: 8,
                        digest: new_digest,
                        pending: true,
                        last: true,
                    },
                ),
                encode_cut(seq + 2, 6, 6),
            ],
        );
        assert!(matches!(
            publisher.publish_latest(&mut content).unwrap(),
            PublishOutcome::Published { export_generation: 6, .. }
        ));
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn native_roots_and_unrestored_bases_fail_closed() {
        let dir = temp_dir("native");
        let backend = five_bucket(&dir);
        let native = {
            use crate::checkpoint_segments::CheckpointManifest;
            let manifest = CheckpointManifest {
                v: 2,
                minor: 0,
                schema: 1,
                generation: 1,
                next_ino: 2,
                root: 1,
                inodes: vec![],
                snapshots: BTreeMap::new(),
                quotas: BTreeMap::new(),
                list_limits: BTreeMap::new(),
                pack_locations: BTreeMap::new(),
                dialect: None,
            };
            let bytes = crate::checkpoint_codec::encode_v2(&manifest, 1 << 20).unwrap();
            let digest = sha256_hex(&bytes);
            backend.put(&format!("metadata/{digest}"), &bytes).unwrap();
            backend.put(POINTER_KEY, digest.as_bytes()).unwrap();
            digest
        };
        let error = match KepPublisher::new(backend.clone(), FenceConfig::default(), config(true), 0)
        {
            Ok(_) => panic!("a native durable root must be refused"),
            Err(error) => error,
        };
        assert_eq!(error.code, libc::EINVAL);
        assert_eq!(backend.get(POINTER_KEY, POINTER_LIMIT).unwrap(), native.as_bytes());

        // UNRESTORED basis never publishes.
        let dir2 = temp_dir("unrestored");
        let backend2 = five_bucket(&dir2);
        let mut publisher = publisher(backend2.clone(), true);
        let mut records = file_fixture(&[("a", b"alpha")], 3, false).records;
        records[0] = encode_epoch(
            FLAG_BASELINE_CONTEXT,
            1,
            3,
            &EpochBody {
                basis: Basis::Unrestored,
                tree_gran: 1 << 20,
                layout_epoch: 0,
                next_ino: 3,
            },
        );
        records.push(encode_cut(100, 3, 3));
        apply_all(&mut publisher, &records);
        let mut content = FakeContent::default();
        content.add(b"alpha");
        assert!(matches!(
            publisher.publish_latest(&mut content).unwrap(),
            PublishOutcome::FencedOut(_)
        ));
        std::fs::remove_dir_all(dir).ok();
        std::fs::remove_dir_all(dir2).ok();
    }

    #[test]
    fn a_layout_gran_mismatch_fails_closed() {
        let dir = temp_dir("gran");
        let backend = five_bucket(&dir);
        let mut publisher = publisher(backend, true);
        let mut records = file_fixture(&[("a", b"alpha")], 3, false).records;
        records[0] = encode_epoch(
            FLAG_BASELINE_CONTEXT,
            1,
            3,
            &EpochBody {
                basis: Basis::Fresh,
                tree_gran: 4096,
                layout_epoch: 0,
                next_ino: 3,
            },
        );
        let error = publisher
            .apply_record(&Record::parse(&records[0]).unwrap())
            .unwrap_err();
        assert_eq!(error.code, libc::EINVAL);
        std::fs::remove_dir_all(dir).ok();
    }

    // ---- export loop tests (synthetic KEP streams) ----

    struct Scripted {
        steps: VecDeque<StreamStep>,
        content: FakeContent,
        acks: Vec<u64>,
        baselines: u64,
    }

    impl Scripted {
        fn new(records: Vec<Vec<u8>>, content: FakeContent, idle: usize) -> Self {
            let mut steps = records.into_iter().map(StreamStep::Record).collect::<VecDeque<_>>();
            for _ in 0..idle {
                steps.push_back(StreamStep::Idle);
            }
            Self {
                steps,
                content,
                acks: Vec::new(),
                baselines: 0,
            }
        }
    }

    impl ContentSource for Scripted {
        fn read_content(&mut self, cid: u64, digest: &[u8; 32], len: u64) -> Result<Vec<u8>> {
            self.content.read_content(cid, digest, len)
        }
        fn acknowledge(&mut self, digest: &[u8; 32], status: i32) -> Result<()> {
            self.content.acknowledge(digest, status)
        }
    }

    impl ExportSource for Scripted {
        fn next_step(&mut self) -> Result<StreamStep> {
            Ok(self.steps.pop_front().unwrap_or(StreamStep::End))
        }
        fn ack_cursor(&mut self, seq: u64) -> Result<()> {
            self.acks.push(seq);
            Ok(())
        }
        fn request_baseline(&mut self) -> Result<()> {
            self.baselines += 1;
            Ok(())
        }
    }

    fn loop_options(publish_limit: u64) -> LoopOptions {
        LoopOptions {
            publish_limit,
            idle_sleep: Duration::ZERO,
            ack_batch: 4,
            max_consecutive_failures: 4,
            failure_backoff: Duration::ZERO,
            ..LoopOptions::default()
        }
    }

    #[test]
    fn export_loop_publishes_a_synthetic_stream() {
        let dir = temp_dir("loop");
        let backend = five_bucket(&dir);
        let mut publisher = publisher(backend.clone(), true);
        let fixture = file_fixture(&[("a", b"alpha"), ("b", b"beta")], 5, true);
        let mut source = Scripted::new(fixture.records.clone(), fixture.content.clone(), 3);
        let report = run_export_loop(&mut source, &mut publisher, &loop_options(1)).unwrap();
        assert_eq!(report.published, 1);
        assert_eq!(report.records as usize, fixture.records.len());
        assert!(!source.acks.is_empty());
        assert!(backend.get(POINTER_KEY, POINTER_LIMIT).is_ok());
        // Normal export observes the second cut as a newer generation.
        let second = file_fixture(&[("c", b"gamma")], 7, true);
        let mut steps = VecDeque::new();
        for record in second.records {
            steps.push_back(StreamStep::Record(record));
        }
        steps.push_back(StreamStep::Idle);
        let mut source = Scripted {
            steps,
            content: second.content,
            acks: Vec::new(),
            baselines: 0,
        };
        let report = run_export_loop(&mut source, &mut publisher, &loop_options(1)).unwrap();
        assert_eq!(report.published, 1);
        assert_eq!(publisher.published().unwrap().export_generation, 7);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn export_loop_handles_baseline_required() {
        let dir = temp_dir("loop-enodata");
        let backend = five_bucket(&dir);
        let mut publisher = publisher(backend.clone(), true);
        struct EnodataSource {
            inner: Scripted,
            expired_once: std::cell::Cell<bool>,
        }
        impl ContentSource for EnodataSource {
            fn read_content(&mut self, cid: u64, digest: &[u8; 32], len: u64) -> Result<Vec<u8>> {
                self.inner.read_content(cid, digest, len)
            }
            fn acknowledge(&mut self, digest: &[u8; 32], status: i32) -> Result<()> {
                self.inner.acknowledge(digest, status)
            }
        }
        impl ExportSource for EnodataSource {
            fn next_step(&mut self) -> Result<StreamStep> {
                if !self.expired_once.replace(true) {
                    return Err(Error::new(libc::ENODATA, "cursor expired"));
                }
                self.inner.next_step()
            }
            fn ack_cursor(&mut self, seq: u64) -> Result<()> {
                self.inner.ack_cursor(seq)
            }
            fn request_baseline(&mut self) -> Result<()> {
                self.inner.request_baseline()
            }
        }
        let fixture = file_fixture(&[("a", b"alpha")], 5, true);
        let mut source = EnodataSource {
            inner: Scripted::new(fixture.records.clone(), fixture.content.clone(), 2),
            expired_once: std::cell::Cell::new(false),
        };
        let report = run_export_loop(&mut source, &mut publisher, &loop_options(1)).unwrap();
        assert_eq!(report.baseline_required, 1);
        assert_eq!(source.inner.baselines, 1);
        assert_eq!(report.published, 1);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn barrier_waits_for_the_published_watermark_or_times_out() {
        let dir = temp_dir("barrier");
        let backend = five_bucket(&dir);
        let mut publisher = publisher(backend.clone(), true);
        let fixture = file_fixture(&[("a", b"alpha")], 5, true);
        let mut source = Scripted::new(fixture.records.clone(), fixture.content.clone(), 3);
        let mut options = loop_options(0);
        options.barrier = Some(Barrier {
            mode: BarrierMode::Published,
            generation: 5,
            timeout: Duration::from_secs(5),
        });
        let report = run_export_loop(&mut source, &mut publisher, &options).unwrap();
        assert_eq!(report.published, 1);
        assert_eq!(publisher.counters().publish_generation, 5);
        // A barrier that can never be reached inside a zero budget is a
        // bounded EAGAIN with the observed watermark, never a hang.
        let error = run_export_loop(&mut source, &mut publisher, &{
            let mut timed = loop_options(0);
            timed.barrier = Some(Barrier {
                mode: BarrierMode::Published,
                generation: 99,
                timeout: Duration::ZERO,
            });
            timed
        })
        .unwrap_err();
        assert_eq!(error.code, libc::EAGAIN);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn snapshot_subtrees_stay_published_across_live_tree_changes() {
        let dir = temp_dir("snapshot");
        let backend = five_bucket(&dir);
        let mut publisher = publisher(backend.clone(), true);
        let mut content = FakeContent::default();
        let live = content.add(b"live-v1");
        let frozen = content.add(b"frozen");
        let mut records = Vec::new();
        records.push(encode_epoch(
            FLAG_BASELINE_CONTEXT,
            1,
            3,
            &EpochBody {
                basis: Basis::Fresh,
                tree_gran: 1 << 20,
                layout_epoch: 0,
                next_ino: 11,
            },
        ));
        records.push(encode_node(
            FLAG_BASELINE_CONTEXT,
            2,
            3,
            1,
            &NodeBody {
                kind: KIND_DIR,
                mode: 0o755,
                nlink: 2,
                parent: 1,
                generation: 1,
                ..NodeBody::default()
            },
        ));
        records.push(encode_dirent_add(
            FLAG_BASELINE_CONTEXT,
            3,
            3,
            1,
            &DirentBody {
                child_ino: 2,
                cookie: 0,
                dir_generation: 1,
                name: b"a".to_vec(),
            },
        ));
        records.push(encode_node(
            FLAG_BASELINE_CONTEXT,
            4,
            3,
            2,
            &NodeBody {
                kind: KIND_REG,
                mode: 0o644,
                nlink: 1,
                parent: 1,
                size: 7,
                generation: 1,
                ..NodeBody::default()
            },
        ));
        records.push(encode_extent(
            5,
            3,
            2,
            0,
            &ExtentBody { cid: 1, len: 7, digest: live, pending: true, last: true },
        ));
        // Volatile-snapshot copy: an unlinked, frozen inode owned by the
        // snapshot registry (SNAP battery below names it as the root).
        records.push(encode_node(
            FLAG_BASELINE_CONTEXT,
            6,
            3,
            10,
            &NodeBody {
                kind: KIND_REG,
                mode: 0o644,
                nlink: 1,
                parent: 1,
                size: 6,
                generation: 1,
                snap_owned: true,
                ..NodeBody::default()
            },
        ));
        records.push(encode_extent(
            7,
            3,
            10,
            0,
            &ExtentBody { cid: 2, len: 6, digest: frozen, pending: true, last: true },
        ));
        records.push(encode_snap(
            FLAG_SNAP_REGISTRY,
            8,
            3,
            &SnapBody { op: SNAP_MARK, uid: 0, root_ino: 0, created_ns: 0, inodes: 0, name: Vec::new() },
        ));
        records.push(encode_snap(
            FLAG_SNAP_REGISTRY,
            9,
            3,
            &SnapBody { op: SNAP_CREATE, uid: 0, root_ino: 10, created_ns: 42, inodes: 1, name: b"s1".to_vec() },
        ));
        records.push(encode_baseline_end(10, 3, 11, 3));
        records.push(encode_cut(11, 3, 3));
        apply_all(&mut publisher, &records);
        match publisher.publish_latest(&mut content).unwrap() {
            PublishOutcome::Published { manifest, .. } => {
                let root = decode_root(&backend.get(&format!("metadata/{manifest}"), 1 << 20).unwrap(), 1 << 20).unwrap();
                assert_eq!(root.snapshots["s1"].root, 10);
            }
            other => panic!("expected publish, got {other:?}"),
        }
        // Change the live file: the frozen snapshot inode and its content
        // must remain in the next generation's segments and manifest.
        let live2 = content.add(b"live-v2");
        apply_all(
            &mut publisher,
            &[
                encode_node(
                    0,
                    200,
                    4,
                    2,
                    &NodeBody {
                        kind: KIND_REG,
                        mode: 0o644,
                        nlink: 1,
                        parent: 1,
                        size: 7,
                        generation: 2,
                        ..NodeBody::default()
                    },
                ),
                encode_extent(201, 4, 2, 0, &ExtentBody { cid: 3, len: 7, digest: live2, pending: true, last: true }),
                encode_cut(202, 4, 4),
            ],
        );
        let manifest = match publisher.publish_latest(&mut content).unwrap() {
            PublishOutcome::Published { manifest, .. } => manifest,
            other => panic!("expected publish, got {other:?}"),
        };
        let root = decode_root(&backend.get(&format!("metadata/{manifest}"), 1 << 20).unwrap(), 1 << 20).unwrap();
        assert_eq!(root.export_generation, 4);
        assert_eq!(root.snapshots["s1"].root, 10);
        let mut snapshot_extent = None;
        let mut live_digest = None;
        for segment in &root.inodes {
            let payload = backend.get(&segment_key(&segment.digest), 1 << 20).unwrap();
            for record in crate::kep::manifest::decode_segment(&payload, 1 << 20).unwrap() {
                match record {
                    Record::Node { hdr, body } if hdr.ino == 10 => {
                        assert!(body.snap_owned, "snapshot inode stays snap_owned");
                    }
                    Record::Extent { hdr, body } if hdr.ino == 10 => snapshot_extent = Some(body.digest),
                    Record::Extent { hdr, body } if hdr.ino == 2 => live_digest = Some(body.digest),
                    _ => {}
                }
            }
        }
        assert_eq!(snapshot_extent, Some(frozen), "frozen content survives the live change");
        assert_eq!(live_digest, Some(live2));
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn export_loop_keeps_a_stale_baseline_from_moving_the_pointer() {
        let dir = temp_dir("loop-stale");
        let backend = five_bucket(&dir);
        let mut publisher = publisher(backend.clone(), true);
        let fixture = file_fixture(&[("a", b"alpha")], 5, true);
        let new_baseline = encode_epoch(
            FLAG_BASELINE_CONTEXT,
            500,
            6,
            &EpochBody {
                basis: Basis::Fresh,
                tree_gran: 1 << 20,
                layout_epoch: 0,
                next_ino: 3,
            },
        );
        publisher.pre_pointer_hook = Some(Box::new(move |publisher: &mut KepPublisher| {
            let record = Record::parse(&new_baseline).unwrap();
            publisher.apply_record(&record).unwrap();
        }));
        let mut source = Scripted::new(fixture.records.clone(), fixture.content.clone(), 3);
        let error = run_export_loop(&mut source, &mut publisher, &loop_options(1)).unwrap_err();
        assert_eq!(error.code, libc::ENODATA, "stream ended without a publication");
        assert_eq!(
            backend.get(POINTER_KEY, POINTER_LIMIT).unwrap_err().code,
            libc::ENOENT
        );
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn same_kernel_lineage_restart_without_init_continues_monotone() {
        let dir = temp_dir("same-lineage");
        let backend = five_bucket(&dir);
        let stamp_lineage = |records: &mut [Vec<u8>], lineage: u64| {
            // Replace the synthetic EPOCH aux=0 with a nonzero kernel export_epoch.
            let decoded = Record::parse(&records[0]).unwrap();
            if let Record::Epoch { hdr, body } = decoded {
                records[0] = crate::kep::record::encode_record(
                    crate::kep::record::TYPE_EPOCH,
                    hdr.flags,
                    hdr.seq,
                    hdr.generation,
                    0,
                    lineage,
                    &body.encode(),
                );
            }
        };
        {
            let mut first = publisher(backend.clone(), true);
            let mut fx = file_fixture(&[("a", b"alpha")], 5, true);
            stamp_lineage(&mut fx.records, 0xCAFE_1234);
            apply_all(&mut first, &fx.records);
            assert!(matches!(
                first.publish_latest(&mut fx.content).unwrap(),
                PublishOutcome::Published { generation: 5, .. }
            ));
        }
        // Same kernel lineage (e.g. exporter restart or A13 Slot B handover):
        // allowed WITHOUT --init, advancing durable generation monotonically.
        {
            let mut resumed =
                KepPublisher::new(backend.clone(), FenceConfig::default(), config(false), 1)
                    .unwrap();
            let mut fx = file_fixture(&[("a", b"alpha"), ("b", b"beta")], 8, true);
            stamp_lineage(&mut fx.records, 0xCAFE_1234);
            apply_all(&mut resumed, &fx.records);
            match resumed.publish_latest(&mut fx.content).unwrap() {
                PublishOutcome::Published { generation, .. } => assert_eq!(generation, 8),
                other => panic!("expected same-lineage publish, got {other:?}"),
            }
        }
        // Different kernel lineage without --init MUST still be fenced out.
        {
            let mut reloaded =
                KepPublisher::new(backend.clone(), FenceConfig::default(), config(false), 2)
                    .unwrap();
            let mut fx = file_fixture(&[("a", b"alpha")], 12, true);
            stamp_lineage(&mut fx.records, 0xDEAD_BEEF);
            apply_all(&mut reloaded, &fx.records);
            assert!(matches!(
                reloaded.publish_latest(&mut fx.content).unwrap(),
                PublishOutcome::FencedOut(_)
            ));
        }
        std::fs::remove_dir_all(dir).ok();
    }
}
