//! Durable-root publication fencing (UC-031 A08: a recovered old writer must
//! never overwrite a newer durable root).
//!
//! Every durable checkpoint publication ends by moving the single root
//! pointer object `metadata/current`. This module turns that move into a
//! fenced operation:
//!
//! * **Conditional mode** (the backend verifies `If-None-Match` /
//!   `If-Match` on PUT, probed once at startup): the pointer move is a real
//!   compare-and-swap. Genesis uses `If-None-Match: *`; updates carry the
//!   version this writer last observed on `metadata/current`. A 409/412 means
//!   another writer won the race: the writer re-reads the winner, refuses to
//!   regress the generation, and retries the CAS only when its own generation
//!   is strictly newer, bounded by `max_conflict_retries`. Otherwise it fails
//!   closed (`ESTALE`/`EEXIST`) and reports the publication as not published.
//! * **Epoch fallback** (only when the backend cannot do conditional PUTs and
//!   `require_conditional` is false): a fencing record carrying an owner
//!   epoch is written before the pointer PUT, and after the PUT the writer
//!   re-reads `metadata/current` and the record. If the pointer no longer
//!   names its root, or a higher epoch appeared, it fails closed
//!   (`ESTALE`) and records a `fencing_violation`.
//!
//! Residual race (epoch fallback only, documented here and in
//! `prd/checkpoint-retention.md`): the pointer and the fence record are two
//! independent objects, so a writer whose record was superseded between its
//! pointer PUT and its read-back window is detected, but a writer that
//! *neither* observes the newer record nor has its pointer overwritten before
//! the read-back cannot be distinguished from the winner. Conditional mode
//! has no such window; deployments that require the strong guarantee set
//! `fencing.require_conditional = true`, which refuses startup when the probe
//! cannot verify conditional PUTs.
//!
//! Persisted additions are optional and backward compatible:
//! `fencing/durable-v1` is a small JSON record ({writer, epoch, generation,
//! digest}) that readers predating this module never touch, and old binaries
//! see new roots through the unchanged `metadata/current` pointer and root
//! object formats. A missing, malformed or unknown-version record is treated
//! as absent (generation 0); the record's confirmed generation and the
//! pointer's real root generation are both checked before any publication.
use crate::storage::{Backend, ConditionalPut, ObjectVersion, PutPrecondition};
use crate::{now_ns, Error, Result};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// The single mutable durable-root pointer (unchanged layout).
pub const POINTER_KEY: &str = "metadata/current";
/// Additive fence record: owner epoch + last confirmed durable generation.
/// Old binaries never read or write it; unknown-version records are ignored.
pub const FENCE_KEY: &str = "fencing/durable-v1";
/// One small probe object for the conditional-write capability test. It is
/// overwritten in place and never deleted: deleting would race a concurrent
/// probe and misclassify a conditional backend as fallback. The `fencing/`
/// class is unknown to the metadata GC, which never deletes unknown classes.
pub const PROBE_KEY: &str = "fencing/probe-v1";
const FENCE_VERSION: u32 = 1;
const POINTER_LIMIT: usize = 128;
const RECORD_LIMIT: usize = 4 << 10;

/// Fencing configuration (server config section `fencing`).
#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Master switch; disabling restores the legacy unconditional pointer PUT
    /// (counted as a fallback publication, never silently).
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    /// `true` refuses startup/publication when the backend cannot verify
    /// conditional PUTs. `false` (default) permits the verified epoch
    /// fallback and counts every publication through it.
    #[serde(default = "default_require_conditional")]
    pub require_conditional: bool,
    /// Bound on re-read/re-validate/retry cycles after a lost conditional
    /// race before the publication fails closed.
    #[serde(default = "default_conflict_retries")]
    pub max_conflict_retries: u64,
}

fn default_enabled() -> bool {
    true
}

fn default_require_conditional() -> bool {
    false
}

fn default_conflict_retries() -> u64 {
    4
}

impl Default for Config {
    fn default() -> Self {
        Self {
            enabled: default_enabled(),
            require_conditional: default_require_conditional(),
            max_conflict_retries: default_conflict_retries(),
        }
    }
}

impl Config {
    pub fn validate(&self) -> Result<()> {
        if self.max_conflict_retries > 64 {
            return Err(Error::new(
                libc::EINVAL,
                "fencing.max_conflict_retries must be 0..=64",
            ));
        }
        Ok(())
    }
}

/// Resolved publication-fencing capability of the backend.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Capability {
    /// The backend verifies conditional PUTs; publication uses a real CAS.
    Conditional,
    /// No conditional PUT: the owner-epoch + read-back protocol fences the
    /// publication (with a documented residual race).
    EpochFallback,
    /// Fencing disabled by configuration; the pointer PUT is the legacy
    /// unconditional one.
    Disabled,
}

impl Capability {
    pub fn as_str(self) -> &'static str {
        match self {
            Capability::Conditional => "conditional",
            Capability::EpochFallback => "epoch-fallback",
            Capability::Disabled => "disabled",
        }
    }
}

/// Publication fencing counters (monotonic totals surfaced in `status` and
/// `/metrics`).
#[derive(Default)]
pub struct Counters {
    /// Conditional PUTs rejected because another writer moved the pointer
    /// first (HTTP 409/412).
    pub conflicts: AtomicU64,
    /// Publications failed closed by the fence (stale generation, lost epoch,
    /// read-back mismatch, retries exhausted).
    pub fenced: AtomicU64,
    /// Successful publications through the unconditional epoch fallback.
    pub fallback_unconditional: AtomicU64,
    /// Detected fencing violations in fallback mode: the writer's pointer was
    /// overwritten or its epoch was superseded by the read-back.
    pub violations: AtomicU64,
}

/// Status snapshot for the `status` RPC.
#[derive(Clone, Copy, Debug)]
pub struct FencingStatus {
    pub capability: Option<Capability>,
    pub conflicts: u64,
    pub fenced: u64,
    pub fallback_unconditional: u64,
    pub violations: u64,
}

/// Persisted fence record. `confirmed` distinguishes a successfully published
/// generation (safe as a monotonic floor) from a write-ahead epoch record of
/// an attempt that may never have reached the pointer.
#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
struct FenceRecord {
    v: u32,
    writer: String,
    epoch: u64,
    generation: u64,
    digest: String,
    ts_ns: u64,
    #[serde(default)]
    confirmed: bool,
    #[serde(default)]
    mode: String,
}

/// The pointer state this writer last observed (its CAS base).
#[derive(Clone, Debug)]
struct Observed {
    digest: String,
    version: Option<ObjectVersion>,
}

struct Inner {
    config: Config,
    capability: Option<Capability>,
    observed: Option<Observed>,
    /// Monotonic floor: the highest durable generation this writer has
    /// recovered or successfully published.
    floor: u64,
}

/// Fenced durable-root publisher. One instance per `Fs`; the capability probe
/// result and the observed pointer version are cached across publications.
pub struct RootFencer {
    backend: Arc<dyn Backend>,
    inner: Mutex<Inner>,
    counters: Counters,
    writer: String,
    last_epoch: AtomicU64,
}

impl RootFencer {
    pub fn new(backend: Arc<dyn Backend>, config: Config) -> Self {
        let mut nonce = [0u8; 16];
        let _ = std::fs::File::open("/dev/urandom")
            .and_then(|mut file| std::io::Read::read_exact(&mut file, &mut nonce));
        let writer = format!("{}-{}", std::process::id(), hex::encode(nonce));
        Self {
            backend,
            inner: Mutex::new(Inner {
                config,
                capability: None,
                observed: None,
                floor: 0,
            }),
            counters: Counters::default(),
            writer,
            last_epoch: AtomicU64::new(0),
        }
    }

    /// Replace the configuration before first use (server startup wiring).
    pub fn set_config(&self, config: Config) -> Result<()> {
        let mut inner = self.lock()?;
        if inner.capability.is_some() || inner.observed.is_some() {
            return Err(Error::new(
                libc::EBUSY,
                "fencing configuration moved after first publication",
            ));
        }
        inner.config = config;
        Ok(())
    }

    pub fn counters(&self) -> &Counters {
        &self.counters
    }

    /// Status snapshot (capability + counters) for the `status` RPC.
    pub fn status(&self) -> FencingStatus {
        FencingStatus {
            capability: self.capability(),
            conflicts: self.counters.conflicts.load(Ordering::Relaxed),
            fenced: self.counters.fenced.load(Ordering::Relaxed),
            fallback_unconditional: self.counters.fallback_unconditional.load(Ordering::Relaxed),
            violations: self.counters.violations.load(Ordering::Relaxed),
        }
    }

    pub fn capability(&self) -> Option<Capability> {
        self.inner.lock().ok().and_then(|inner| inner.capability)
    }

    /// Seed the fence from a recovered durable root. Called by `Fs::recover`
    /// under the assumption that the pointer just read is the current one.
    pub fn note_recovered(&self, digest: &str, generation: u64) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.floor = inner.floor.max(generation);
            inner.observed = Some(Observed {
                digest: digest.to_string(),
                version: None,
            });
        }
    }

    /// Probe (once, cached) whether the backend verifies conditional PUTs.
    /// Startup calls this so a `require_conditional` refusal happens before
    /// any checkpoint is served, not at the first publication.
    pub fn probe(&self) -> Result<Capability> {
        let config = self.config()?;
        if !config.enabled {
            return Ok(Capability::Disabled);
        }
        if let Some(capability) = self.capability() {
            return self.resolve(capability, &config);
        }
        let capability = self.probe_backend()?;
        {
            let mut inner = self.lock()?;
            inner.capability = Some(capability);
        }
        self.resolve(capability, &config)
    }

    fn resolve(&self, capability: Capability, config: &Config) -> Result<Capability> {
        if capability == Capability::EpochFallback && config.require_conditional {
            return Err(Error::new(
                libc::ENOTSUP,
                "backend cannot verify conditional PUTs; set fencing.require_conditional=false \
                 to permit the verified epoch fallback",
            ));
        }
        Ok(capability)
    }

    /// Two cheap conditional PUTs on one probe object: a conditional create
    /// must succeed (or report an existing probe), and an `If-Match` with a
    /// deliberately wrong version must be rejected. A backend that accepts
    /// the mismatched write ignores the header and is not conditional.
    fn probe_backend(&self) -> Result<Capability> {
        let value = b"dtfs-fencing-probe-v1".to_vec();
        let created =
            match self
                .backend
                .put_conditional(PROBE_KEY, value.clone(), PutPrecondition::Absent)
            {
                Ok(ConditionalPut::Stored(_)) | Ok(ConditionalPut::Conflict) => true,
                Ok(ConditionalPut::Unsupported) => false,
                Err(error) if error.code == libc::EEXIST => true,
                Err(error) if error.code == libc::ENOTSUP => false,
                Err(error) => return Err(error),
            };
        let mut conditional = false;
        if created {
            let mismatched = ObjectVersion::new("\"dtfs-fencing-probe-mismatch\"");
            match self.backend.put_conditional(
                PROBE_KEY,
                value,
                PutPrecondition::Version(&mismatched),
            ) {
                Ok(ConditionalPut::Conflict) => conditional = true,
                Ok(ConditionalPut::Stored(_)) | Ok(ConditionalPut::Unsupported) => {}
                Err(error) if error.code == libc::EEXIST => conditional = true,
                Err(error) if error.code == libc::ENOTSUP => {}
                Err(error) => return Err(error),
            }
        }
        if conditional {
            // The publication path needs the *current* version on every
            // re-read; a backend that enforces `If-Match` but hides the
            // object revision on GET cannot serve the CAS and falls back.
            match self.backend.get_versioned(PROBE_KEY, POINTER_LIMIT) {
                Ok((_, Some(_))) => {}
                Ok((_, None)) => conditional = false,
                Err(error) if error.code == libc::ENOENT => conditional = false,
                Err(error) => return Err(error),
            }
        }
        // The probe object is intentionally left in place. Deleting it would
        // race a concurrent probe (another writer joining the same backend)
        // between its `If-Match` check and its version read, misclassifying a
        // conditional backend as fallback-only. It is one small object in the
        // unknown `fencing/` class, which the metadata GC never sweeps.
        Ok(if conditional {
            Capability::Conditional
        } else {
            Capability::EpochFallback
        })
    }

    fn config(&self) -> Result<Config> {
        Ok(self.lock()?.config.clone())
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Inner>> {
        self.inner
            .lock()
            .map_err(|_| Error::new(libc::EIO, "fencing state poisoned"))
    }

    fn next_epoch(&self) -> u64 {
        let now = now_ns();
        loop {
            let last = self.last_epoch.load(Ordering::Relaxed);
            let next = now.max(last.saturating_add(1));
            if self
                .last_epoch
                .compare_exchange_weak(last, next, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                return next;
            }
        }
    }

    fn note_fenced(&self, message: &str) -> Error {
        self.note_fenced_code(libc::ESTALE, message)
    }

    fn note_fenced_code(&self, code: i32, message: &str) -> Error {
        self.counters.fenced.fetch_add(1, Ordering::Relaxed);
        eprintln!("dtfs fencing: {message}");
        Error::new(code, message)
    }

    /// Publish `digest` as the durable root for `generation`.
    pub fn publish(&self, digest: &str, generation: u64, read_limit: usize) -> Result<()> {
        if digest.len() != 64 || !digest.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(Error::new(libc::EINVAL, "invalid durable root digest"));
        }
        let capability = self.probe()?;
        // Persisted confirmed generation + this writer's recovered/published
        // floor: a publication never moves the durable generation backwards,
        // even when fencing is disabled.
        let record = self.read_record()?;
        {
            let mut inner = self.lock()?;
            if let Some(record) = record.as_ref().filter(|record| record.confirmed) {
                inner.floor = inner.floor.max(record.generation);
            }
        }
        self.enforce_floor(digest, generation)?;
        match capability {
            Capability::Disabled => {
                self.counters
                    .fallback_unconditional
                    .fetch_add(1, Ordering::Relaxed);
                self.backend.put(POINTER_KEY, digest.as_bytes())?;
                self.record_success(digest, generation)?;
                Ok(())
            }
            Capability::Conditional => self.publish_conditional(digest, generation, read_limit),
            Capability::EpochFallback => {
                self.publish_epoch(digest, generation, read_limit, record.as_ref())
            }
        }
    }

    /// Refuse to publish below the observed durable generation. An equal
    /// generation is allowed through to the CAS/epoch check: it is a
    /// legitimate retry of the same generation after a failed attempt, and
    /// the pointer observation refuses equality against a different
    /// already-published root.
    fn enforce_floor(&self, digest: &str, generation: u64) -> Result<()> {
        let (floor, same_digest) = {
            let inner = self.lock()?;
            (
                inner.floor,
                inner
                    .observed
                    .as_ref()
                    .is_some_and(|observed| observed.digest == digest),
            )
        };
        if generation < floor && !same_digest {
            return Err(self.note_fenced(&format!(
                "refusing durable root generation {generation} below observed generation {floor}"
            )));
        }
        Ok(())
    }

    fn publish_conditional(&self, digest: &str, generation: u64, read_limit: usize) -> Result<()> {
        let config = self.config()?;
        let mut refresh = {
            let inner = self.lock()?;
            inner
                .observed
                .as_ref()
                .is_none_or(|observed| observed.version.is_none())
        };
        let mut attempts = 0u64;
        loop {
            let observed = if std::mem::replace(&mut refresh, false) {
                self.refresh_observed(generation, read_limit)?
            } else {
                self.lock()?.observed.clone()
            };
            let outcome = match &observed {
                None => self.backend.put_conditional(
                    POINTER_KEY,
                    digest.as_bytes().to_vec(),
                    PutPrecondition::Absent,
                )?,
                Some(observation) if observation.digest == digest => {
                    // The pointer already names this exact root (retried
                    // publication or a concurrent writer of identical
                    // content). No pointer move; record the generation.
                    self.record_success(digest, generation)?;
                    return Ok(());
                }
                Some(observation) => {
                    let version = observation.version.clone().ok_or_else(|| {
                        Error::new(libc::EIO, "conditional publication has no pointer version")
                    })?;
                    self.backend.put_conditional(
                        POINTER_KEY,
                        digest.as_bytes().to_vec(),
                        PutPrecondition::Version(&version),
                    )?
                }
            };
            match outcome {
                ConditionalPut::Stored(version) => {
                    {
                        let mut inner = self.lock()?;
                        inner.observed = Some(Observed {
                            digest: digest.to_string(),
                            version,
                        });
                    }
                    self.record_success(digest, generation)?;
                    return Ok(());
                }
                ConditionalPut::Conflict => {
                    self.counters.conflicts.fetch_add(1, Ordering::Relaxed);
                    attempts += 1;
                    if attempts > config.max_conflict_retries {
                        return Err(self.note_fenced(&format!(
                            "durable root publication lost {attempts} consecutive pointer races"
                        )));
                    }
                    // Re-read the winner and re-validate that this writer's
                    // generation is strictly newer before retrying the CAS.
                    refresh = true;
                }
                ConditionalPut::Unsupported => {
                    self.downgrade()?;
                    if config.require_conditional {
                        self.counters.fenced.fetch_add(1, Ordering::Relaxed);
                        let message =
                            "backend refused a conditional pointer write that the probe accepted";
                        eprintln!("dtfs fencing: {message}");
                        return Err(Error::new(libc::ENOTSUP, message));
                    }
                    return self.publish_epoch(digest, generation, read_limit, None);
                }
            }
        }
    }

    fn downgrade(&self) -> Result<()> {
        let mut inner = self.lock()?;
        inner.capability = Some(Capability::EpochFallback);
        Ok(())
    }

    /// Read `metadata/current` with its version. When the pointer moved since
    /// this writer's last observation, the winner's real root generation is
    /// decoded and this publication is refused unless strictly newer.
    fn refresh_observed(&self, generation: u64, read_limit: usize) -> Result<Option<Observed>> {
        let (pointer, version) = match self.backend.get_versioned(POINTER_KEY, POINTER_LIMIT) {
            Ok(value) => value,
            Err(error) if error.code == libc::ENOENT => {
                self.lock()?.observed = None;
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        let pointer_digest = parse_pointer(&pointer)?;
        let known = self.lock()?.observed.clone();
        if let Some(known) = known {
            if known.digest == pointer_digest {
                let mut observed = known;
                observed.version = version.or(observed.version);
                self.lock()?.observed = Some(observed.clone());
                return Ok(Some(observed));
            }
        }
        let pointer_generation =
            root_generation(self.backend.as_ref(), &pointer_digest, read_limit)?;
        {
            let mut inner = self.lock()?;
            inner.floor = inner.floor.max(pointer_generation);
            inner.observed = Some(Observed {
                digest: pointer_digest.clone(),
                version: version.clone(),
            });
        }
        if generation <= pointer_generation {
            // A conditional publication that lost to a newer (or equal)
            // published root reports a conflict, matching the genesis
            // concurrent-initialization contract.
            return Err(self.note_fenced_code(
                libc::EEXIST,
                &format!(
                    "refusing durable root generation {generation}: the published root is generation {pointer_generation}"
                ),
            ));
        }
        Ok(Some(Observed {
            digest: pointer_digest,
            version,
        }))
    }

    /// Owner-epoch fallback: write-ahead fence record, unconditional pointer
    /// PUT, then read-back verification of both objects.
    fn publish_epoch(
        &self,
        digest: &str,
        generation: u64,
        read_limit: usize,
        record: Option<&FenceRecord>,
    ) -> Result<()> {
        // A write-ahead record from a failed attempt is not a durable
        // generation; only the pointer decides. If the pointer moved since
        // this writer's last observation, decode the winner's generation and
        // refuse to overwrite a newer root.
        let pointer_digest = match self.backend.get(POINTER_KEY, POINTER_LIMIT) {
            Ok(pointer) => Some(parse_pointer(&pointer)?),
            Err(error) if error.code == libc::ENOENT => None,
            Err(error) => return Err(error),
        };
        let known = self.lock()?.observed.clone();
        if pointer_digest.as_deref() == Some(digest) {
            // The pointer already names this exact root: a previous attempt
            // moved it but lost its acknowledgement (read-back or record
            // write failure). Confirm the publication instead of failing a
            // same-generation retry against the root it just published.
            self.counters
                .fallback_unconditional
                .fetch_add(1, Ordering::Relaxed);
            let floor = {
                let mut inner = self.lock()?;
                inner.floor = inner.floor.max(generation);
                inner.observed = Some(Observed {
                    digest: digest.to_string(),
                    version: None,
                });
                inner.floor
            };
            let confirmed = FenceRecord {
                v: FENCE_VERSION,
                writer: self.writer.clone(),
                epoch: self.next_epoch(),
                generation: floor,
                digest: digest.to_string(),
                ts_ns: now_ns(),
                confirmed: true,
                mode: "epoch".to_string(),
            };
            self.write_record(&confirmed)?;
            return Ok(());
        }
        match (&pointer_digest, known) {
            (Some(pointer_digest), Some(known)) if known.digest == *pointer_digest => {}
            (Some(pointer_digest), _) => {
                let pointer_generation =
                    root_generation(self.backend.as_ref(), pointer_digest, read_limit)?;
                {
                    let mut inner = self.lock()?;
                    inner.floor = inner.floor.max(pointer_generation);
                }
                if generation <= pointer_generation {
                    return Err(self.note_fenced(&format!(
                        "refusing unconditional durable root generation {generation}: \
                         the published root is generation {pointer_generation}"
                    )));
                }
            }
            (None, _) => {}
        }
        // Epoch ordering: always supersede the highest epoch we have already
        // observed, so clock skew between writers cannot make a fresh record
        // look older than the one it replaces.
        let observed_epoch = record.map_or(0, |record| record.epoch);
        let epoch = self.next_epoch().max(observed_epoch.saturating_add(1));
        let write_ahead = FenceRecord {
            v: FENCE_VERSION,
            writer: self.writer.clone(),
            epoch,
            generation,
            digest: digest.to_string(),
            ts_ns: now_ns(),
            confirmed: false,
            mode: "epoch".to_string(),
        };
        self.write_record(&write_ahead)?;
        self.backend.put(POINTER_KEY, digest.as_bytes())?;
        // Read-back: our pointer move and our epoch must both still be the
        // winners. Anything else is the fallback's residual race surfacing.
        let readback_pointer = parse_pointer(&self.backend.get(POINTER_KEY, POINTER_LIMIT)?)?;
        self.counters
            .fallback_unconditional
            .fetch_add(1, Ordering::Relaxed);
        if readback_pointer != digest {
            self.counters.violations.fetch_add(1, Ordering::Relaxed);
            return Err(self.note_fenced(&format!(
                "unconditional publication of generation {generation} (epoch {epoch}) \
                 was overwritten by writer {}",
                readback_pointer
            )));
        }
        if let Some(current) = self.read_record()? {
            if current.epoch > epoch {
                self.counters.violations.fetch_add(1, Ordering::Relaxed);
                return Err(self.note_fenced(&format!(
                    "fencing epoch {epoch} of writer {} superseded by epoch {} of writer {} \
                     (leadership lost)",
                    self.writer, current.epoch, current.writer
                )));
            }
        }
        let confirmed = FenceRecord {
            confirmed: true,
            mode: "epoch".to_string(),
            ..write_ahead
        };
        self.write_record(&confirmed)?;
        let mut inner = self.lock()?;
        inner.floor = inner.floor.max(generation);
        inner.observed = Some(Observed {
            digest: digest.to_string(),
            version: None,
        });
        Ok(())
    }

    /// Conditional-mode success: persist the confirmed generation record.
    /// The record is additive evidence for the monotonic check; the pointer
    /// CAS already made the publication durable.
    fn record_success(&self, digest: &str, generation: u64) -> Result<()> {
        let floor = {
            let mut inner = self.lock()?;
            inner.floor = inner.floor.max(generation);
            inner.floor
        };
        let record = FenceRecord {
            v: FENCE_VERSION,
            writer: self.writer.clone(),
            epoch: self.next_epoch(),
            generation: floor,
            digest: digest.to_string(),
            ts_ns: now_ns(),
            confirmed: true,
            mode: "conditional".to_string(),
        };
        self.write_record(&record)?;
        Ok(())
    }

    fn write_record(&self, record: &FenceRecord) -> Result<()> {
        let bytes = serde_json::to_vec(record)?;
        self.backend.put(FENCE_KEY, &bytes)
    }

    fn read_record(&self) -> Result<Option<FenceRecord>> {
        let bytes = match self.backend.get(FENCE_KEY, RECORD_LIMIT) {
            Ok(bytes) => bytes,
            Err(error) if error.code == libc::ENOENT => return Ok(None),
            Err(error) => return Err(error),
        };
        match serde_json::from_slice::<FenceRecord>(&bytes) {
            Ok(record) if record.v == FENCE_VERSION => Ok(Some(record)),
            // Unknown future versions are additive: ignore, never trust.
            Ok(_) => Ok(None),
            Err(_) => {
                eprintln!("dtfs fencing: ignoring a malformed fence record");
                Ok(None)
            }
        }
    }
}

/// Parse the `metadata/current` body as a 64-hex root digest.
fn parse_pointer(bytes: &[u8]) -> Result<String> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| Error::new(libc::EIO, "durable root pointer is not UTF-8"))?;
    if text.len() != 64 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(Error::new(
            libc::EIO,
            "durable root pointer is not a digest",
        ));
    }
    Ok(text.to_string())
}

/// Decode the generation of the root object `digest` names. Handles the v1
/// JSON root (plain or compressed), the v2 segmented manifest, and page-delta
/// frames (the frame header carries the publication generation). Fails closed
/// on a checksum mismatch or unreadable object: a caller deciding whether it
/// may overwrite this root must never guess.
pub(crate) fn root_generation(
    backend: &dyn Backend,
    digest: &str,
    read_limit: usize,
) -> Result<u64> {
    if digest.len() != 64 || !digest.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(Error::new(libc::EINVAL, "invalid durable root digest"));
    }
    #[derive(serde::Deserialize)]
    struct RootHead {
        tree: TreeHead,
    }
    #[derive(serde::Deserialize)]
    struct TreeHead {
        generation: u64,
    }
    let bytes = backend.get(&format!("metadata/{digest}"), read_limit)?;
    if crate::storage::digest(&bytes) != digest {
        return Err(Error::new(
            libc::EIO,
            "durable root object does not match its content address",
        ));
    }
    if let Some(delta) = crate::checkpoint_delta::CheckpointDelta::decode(
        &bytes,
        read_limit.min(crate::checkpoint_delta::MAX_BYTES),
    )? {
        return Ok(delta.generation);
    }
    if crate::checkpoint_codec::is_v2(&bytes) {
        let manifest: crate::checkpoint_segments::CheckpointManifest =
            crate::checkpoint_codec::decode_v2(&bytes, read_limit)?;
        return Ok(manifest.generation);
    }
    if crate::checkpoint_codec::is_v3(&bytes) {
        let manifest: crate::checkpoint_segments::CheckpointManifestV3 =
            crate::checkpoint_codec::decode_v3(&bytes, read_limit.max(16 << 20))?;
        return Ok(manifest.generation);
    }
    let head: RootHead = crate::checkpoint_codec::decode(&bytes, read_limit)?;
    Ok(head.tree.generation)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::{digest, FileBackend};
    use std::path::PathBuf;
    use std::sync::atomic::AtomicU64;

    static SERIAL: AtomicU64 = AtomicU64::new(0);

    fn temp_root(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "dtfs-fencing-{tag}-{}-{}",
            std::process::id(),
            SERIAL.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A stored v1 root object with a chosen generation; returns its digest.
    fn store_root(backend: &dyn Backend, generation: u64) -> String {
        let root = serde_json::json!({
            "schema": 1,
            "tree": {"root": 1, "next_ino": 2, "generation": generation, "inodes": {}},
            "snapshots": {},
            "quotas": {},
            "list_limits": {}
        });
        let bytes = serde_json::to_vec(&root).unwrap();
        let hash = digest(&bytes);
        backend.put(&format!("metadata/{hash}"), &bytes).unwrap();
        hash
    }

    fn fencer(backend: Arc<dyn Backend>, require_conditional: bool) -> RootFencer {
        RootFencer::new(
            backend,
            Config {
                enabled: true,
                require_conditional,
                max_conflict_retries: 4,
            },
        )
    }

    fn pointer(backend: &dyn Backend) -> String {
        String::from_utf8(backend.get(POINTER_KEY, POINTER_LIMIT).unwrap()).unwrap()
    }

    #[test]
    fn conditional_probe_and_publication_succeed_on_a_file_backend() {
        let dir = temp_root("conditional");
        let backend = Arc::new(FileBackend::new(dir.join("objects")).unwrap());
        let fence = fencer(backend.clone(), true);
        assert_eq!(fence.probe().unwrap(), Capability::Conditional);
        // The probe cached its answer without another write.
        assert_eq!(fence.probe().unwrap(), Capability::Conditional);

        let first = store_root(backend.as_ref(), 1);
        fence.publish(&first, 1, 1 << 20).unwrap();
        assert_eq!(pointer(backend.as_ref()), first);
        let second = store_root(backend.as_ref(), 2);
        fence.publish(&second, 2, 1 << 20).unwrap();
        assert_eq!(pointer(backend.as_ref()), second);
        assert_eq!(fence.counters().conflicts.load(Ordering::Relaxed), 0);
        assert_eq!(fence.counters().fenced.load(Ordering::Relaxed), 0);
        let record = fence.read_record().unwrap().expect("confirmed record");
        assert!(record.confirmed);
        assert_eq!(record.generation, 2);
        assert_eq!(record.digest, second);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Backend that lies about the first pointer read (reports it absent) and
    /// plants the real, older winner just before the conditional PUT, so the
    /// writer's first CAS conflicts exactly once.
    struct ConflictOnceBackend {
        inner: FileBackend,
        counter_digest: Mutex<Option<String>>,
        planted: Mutex<bool>,
    }

    impl Backend for ConflictOnceBackend {
        fn get(&self, key: &str, max: usize) -> Result<Vec<u8>> {
            self.inner.get(key, max)
        }
        fn put(&self, key: &str, value: &[u8]) -> Result<()> {
            self.inner.put(key, value)
        }
        fn delete_batch(&self, keys: &[String]) -> Result<()> {
            self.inner.delete_batch(keys)
        }
        fn get_versioned(&self, key: &str, max: usize) -> Result<(Vec<u8>, Option<ObjectVersion>)> {
            if key == POINTER_KEY && !*self.planted.lock().unwrap() {
                return Err(Error::new(libc::ENOENT, "injected stale pointer read"));
            }
            self.inner.get_versioned(key, max)
        }
        fn put_conditional(
            &self,
            key: &str,
            value: Vec<u8>,
            precondition: PutPrecondition<'_>,
        ) -> Result<ConditionalPut> {
            if key == POINTER_KEY {
                let mut planted = self.planted.lock().unwrap();
                if !*planted {
                    *planted = true;
                    if let Some(winner) = self.counter_digest.lock().unwrap().take() {
                        self.inner.put(POINTER_KEY, winner.as_bytes())?;
                    }
                }
            }
            self.inner.put_conditional(key, value, precondition)
        }
        fn name(&self) -> &str {
            "conflict-once"
        }
    }

    #[test]
    fn conflict_retry_converges_on_a_strictly_older_published_root() {
        let dir = temp_root("conflict");
        let file = FileBackend::new(dir.join("objects")).unwrap();
        let winner = store_root(&file, 5);
        let backend = Arc::new(ConflictOnceBackend {
            inner: FileBackend::new(dir.join("objects")).unwrap(),
            counter_digest: Mutex::new(Some(winner.clone())),
            planted: Mutex::new(false),
        });
        let fence = fencer(backend.clone(), true);
        let ours = store_root(backend.as_ref(), 6);
        fence.publish(&ours, 6, 1 << 20).unwrap();
        assert_eq!(pointer(backend.as_ref()), ours);
        assert_eq!(fence.counters().conflicts.load(Ordering::Relaxed), 1);
        assert_eq!(fence.counters().fenced.load(Ordering::Relaxed), 0);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Delegating backend without conditional support (the trait default
    /// reports `Unsupported`), used to exercise the epoch fallback.
    struct EpochBackend {
        inner: FileBackend,
        /// Epoch record planted during the pointer PUT to simulate a
        /// competing writer whose fence record lands after ours.
        poison: Mutex<Option<u64>>,
        poison_writer: Mutex<String>,
        /// Pointer content planted after our pointer PUT to simulate a
        /// competing writer whose root wins the last-writer race.
        steal: Mutex<Option<String>>,
    }

    impl Backend for EpochBackend {
        fn get(&self, key: &str, max: usize) -> Result<Vec<u8>> {
            self.inner.get(key, max)
        }
        fn put(&self, key: &str, value: &[u8]) -> Result<()> {
            self.inner.put(key, value)?;
            if key == POINTER_KEY {
                if let Some(stolen) = self.steal.lock().unwrap().take() {
                    self.inner.put(POINTER_KEY, stolen.as_bytes())?;
                }
                let poison = self.poison.lock().unwrap().take();
                if let Some(epoch) = poison {
                    let record = serde_json::json!({
                        "v": 1,
                        "writer": self.poison_writer.lock().unwrap().clone(),
                        "epoch": epoch,
                        "generation": 0,
                        "digest": "0".repeat(64),
                        "ts_ns": 0,
                        "confirmed": false,
                        "mode": "epoch"
                    });
                    self.inner
                        .put(FENCE_KEY, &serde_json::to_vec(&record).unwrap())?;
                }
            }
            Ok(())
        }
        fn name(&self) -> &str {
            "epoch-fallback"
        }
    }

    #[test]
    fn epoch_fallback_publishes_and_verifies_its_own_epoch() {
        let dir = temp_root("epoch-ok");
        let backend = Arc::new(EpochBackend {
            inner: FileBackend::new(dir.join("objects")).unwrap(),
            poison: Mutex::new(None),
            poison_writer: Mutex::new("competitor".into()),
            steal: Mutex::new(None),
        });
        let fence = fencer(backend.clone(), false);
        assert_eq!(fence.probe().unwrap(), Capability::EpochFallback);
        let root = store_root(backend.as_ref(), 1);
        fence.publish(&root, 1, 1 << 20).unwrap();
        assert_eq!(pointer(backend.as_ref()), root);
        assert_eq!(
            fence
                .counters()
                .fallback_unconditional
                .load(Ordering::Relaxed),
            1
        );
        assert_eq!(fence.counters().violations.load(Ordering::Relaxed), 0);
        let record = fence.read_record().unwrap().unwrap();
        assert!(record.confirmed);
        assert_eq!(record.generation, 1);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn unconditional_fallback_records_a_fencing_violation_when_superseded() {
        let dir = temp_root("epoch-violation");
        let backend = Arc::new(EpochBackend {
            inner: FileBackend::new(dir.join("objects")).unwrap(),
            poison: Mutex::new(Some(u64::MAX)),
            poison_writer: Mutex::new("competitor".into()),
            steal: Mutex::new(None),
        });
        let fence = fencer(backend.clone(), false);
        let root = store_root(backend.as_ref(), 1);
        let error = fence.publish(&root, 1, 1 << 20).unwrap_err();
        assert_eq!(error.code, libc::ESTALE);
        assert_eq!(
            fence
                .counters()
                .fallback_unconditional
                .load(Ordering::Relaxed),
            1
        );
        assert_eq!(fence.counters().violations.load(Ordering::Relaxed), 1);
        assert_eq!(fence.counters().fenced.load(Ordering::Relaxed), 1);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn stale_generation_is_refused_in_both_modes() {
        for (tag, require_conditional) in [("stale-cond", true), ("stale-epoch", false)] {
            let dir = temp_root(tag);
            let file = FileBackend::new(dir.join("objects")).unwrap();
            let backend: Arc<dyn Backend> =
                Arc::new(FileBackend::new(dir.join("objects")).unwrap());
            // A newer writer already published generation 9 and confirmed it.
            let newer = store_root(&file, 9);
            let record = serde_json::json!({
                "v": 1,
                "writer": "newer-writer",
                "epoch": 1,
                "generation": 9,
                "digest": newer,
                "ts_ns": 0,
                "confirmed": true,
                "mode": "conditional"
            });
            file.put(FENCE_KEY, &serde_json::to_vec(&record).unwrap())
                .unwrap();
            file.put(POINTER_KEY, newer.as_bytes()).unwrap();
            let fence = fencer(backend.clone(), require_conditional);
            let stale = store_root(&file, 3);
            let error = fence.publish(&stale, 3, 1 << 20).unwrap_err();
            assert_eq!(error.code, libc::ESTALE, "{tag}");
            assert_eq!(pointer(backend.as_ref()), newer, "{tag}");
            assert_eq!(fence.counters().fenced.load(Ordering::Relaxed), 1, "{tag}");
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn concurrent_probes_on_one_backend_both_resolve_conditional() {
        let dir = temp_root("probe-race");
        let backend: Arc<dyn Backend> = Arc::new(FileBackend::new(dir.join("objects")).unwrap());
        let left = fencer(backend.clone(), true);
        let right = fencer(backend.clone(), true);
        let (left_capability, right_capability) = std::thread::scope(|scope| {
            let left_handle = scope.spawn(|| left.probe().unwrap());
            let right_handle = scope.spawn(|| right.probe().unwrap());
            (left_handle.join().unwrap(), right_handle.join().unwrap())
        });
        assert_eq!(left_capability, Capability::Conditional);
        assert_eq!(right_capability, Capability::Conditional);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn fallback_retry_confirms_a_pointer_that_already_names_our_root() {
        let dir = temp_root("epoch-ack");
        let backend = Arc::new(EpochBackend {
            inner: FileBackend::new(dir.join("objects")).unwrap(),
            poison: Mutex::new(None),
            poison_writer: Mutex::new("competitor".into()),
            steal: Mutex::new(None),
        });
        let root = store_root(backend.as_ref(), 1);
        // A previous attempt moved the pointer but its acknowledgement was
        // lost (read-back or record write failure).
        backend.put(POINTER_KEY, root.as_bytes()).unwrap();
        let fence = fencer(backend.clone(), false);
        fence.publish(&root, 1, 1 << 20).unwrap();
        assert_eq!(pointer(backend.as_ref()), root);
        assert_eq!(
            fence
                .counters()
                .fallback_unconditional
                .load(Ordering::Relaxed),
            1
        );
        assert!(fence.read_record().unwrap().unwrap().confirmed);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn require_conditional_refuses_the_epoch_fallback_at_probe_and_publish() {
        let dir = temp_root("strict");
        let backend = Arc::new(EpochBackend {
            inner: FileBackend::new(dir.join("objects")).unwrap(),
            poison: Mutex::new(None),
            poison_writer: Mutex::new("competitor".into()),
            steal: Mutex::new(None),
        });
        let fence = fencer(backend.clone(), true);
        assert_eq!(fence.probe().unwrap_err().code, libc::ENOTSUP);
        let root = store_root(backend.as_ref(), 1);
        assert_eq!(
            fence.publish(&root, 1, 1 << 20).unwrap_err().code,
            libc::ENOTSUP
        );
        assert_eq!(
            backend.get(POINTER_KEY, POINTER_LIMIT).unwrap_err().code,
            libc::ENOENT,
            "a refused publication never moves the pointer"
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn unconditional_fallback_records_a_violation_when_the_pointer_is_overwritten() {
        let dir = temp_root("epoch-overwritten");
        let file = FileBackend::new(dir.join("objects")).unwrap();
        let stolen = store_root(&file, 0);
        let backend = Arc::new(EpochBackend {
            inner: FileBackend::new(dir.join("objects")).unwrap(),
            poison: Mutex::new(None),
            poison_writer: Mutex::new("competitor".into()),
            steal: Mutex::new(Some(stolen)),
        });
        let fence = fencer(backend.clone(), false);
        let root = store_root(backend.as_ref(), 1);
        let error = fence.publish(&root, 1, 1 << 20).unwrap_err();
        assert_eq!(error.code, libc::ESTALE);
        assert_eq!(
            fence
                .counters()
                .fallback_unconditional
                .load(Ordering::Relaxed),
            1
        );
        assert_eq!(fence.counters().violations.load(Ordering::Relaxed), 1);
        assert_eq!(fence.counters().fenced.load(Ordering::Relaxed), 1);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn disabled_fencing_still_counts_and_checks_the_generation_floor() {
        let dir = temp_root("disabled");
        let backend = Arc::new(FileBackend::new(dir.join("objects")).unwrap());
        let fence = RootFencer::new(
            backend.clone(),
            Config {
                enabled: false,
                require_conditional: false,
                max_conflict_retries: 4,
            },
        );
        assert_eq!(fence.probe().unwrap(), Capability::Disabled);
        let root = store_root(backend.as_ref(), 1);
        fence.publish(&root, 1, 1 << 20).unwrap();
        assert_eq!(pointer(backend.as_ref()), root);
        assert_eq!(
            fence
                .counters()
                .fallback_unconditional
                .load(Ordering::Relaxed),
            1
        );
        // The monotonic floor is independent of the fencing capability.
        let stale = store_root(backend.as_ref(), 0);
        assert_eq!(
            fence.publish(&stale, 0, 1 << 20).unwrap_err().code,
            libc::ESTALE
        );
        std::fs::remove_dir_all(dir).unwrap();
    }
}
