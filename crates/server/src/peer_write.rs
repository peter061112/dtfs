//! Scoped, bounded peer staging for volatile extents and durable page packs.
use crate::{page_pack, peer::Roles, Account};
use dtfs_core::{
    budget::Budget,
    model::{Identity, CHUNK},
    storage::{digest, Backend, Chunks, VerifiedPeerExtent},
    Error, Result,
};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::Sha256;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Condvar, Mutex, Weak,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub const STAGE: &str = "/api/v1/peer-stage";
pub const OBJECT: &str = "/api/v1/peer-object";
pub const FLUSH: &str = "/api/v1/peer-flush";
pub const PAGE_STAGE: &str = "/api/v1/peer-page-pack";
pub const PAGE_COMMIT: &str = "/api/v1/write-page-pack-batch";
pub const PAGE_BYTES: usize = 4096;
pub const MAX_PAGE_ITEMS: usize = 32;
pub const PAGE_STAGE_MAX: usize = PAGE_BYTES * MAX_PAGE_ITEMS;
pub const PAGE_COMMIT_MAX: usize = 8192;
const TTL_MS: u64 = 60_000;
const MAX_ROWS: usize = 256;
const LANES: usize = 2;
const RETRIES: u32 = 3;
const MAX_PAGE_COALESCE_US: u64 = 5000;
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub scope: String,
    pub key_env: String,
    pub token_env: Option<String>,
    pub endpoints: Option<Vec<String>>,
    pub endpoint: Option<String>,
    pub endpoint_env: Option<String>,
    #[serde(default)]
    pub page_bundles: bool,
    #[serde(default)]
    pub page_pack_coalesce_us: u64,
}
#[derive(Clone)]
pub struct Settings {
    scope: String,
    key: Vec<u8>,
    token: Option<String>,
    endpoints: Vec<String>,
    endpoint: Option<String>,
    page_bundles: bool,
    page_pack_coalesce_us: u64,
}
impl Settings {
    pub fn load(cfg: &Config, roles: Roles) -> Result<Self> {
        Self::load_with_env(cfg, roles, |name| std::env::var(name).ok())
    }

    fn load_with_env(
        cfg: &Config,
        roles: Roles,
        read_env: impl Fn(&str) -> Option<String>,
    ) -> Result<Self> {
        if cfg.page_pack_coalesce_us > MAX_PAGE_COALESCE_US
            || (cfg.page_pack_coalesce_us != 0 && (!roles.data_only || !cfg.page_bundles))
        {
            return Err(err(
                "page pack coalescing requires a data peer and a window up to 5000 us",
            ));
        }
        if cfg.scope.is_empty()
            || cfg.scope.len() > 128
            || !cfg
                .scope
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.:/".contains(&b))
        {
            return Err(err("invalid peer-write scope"));
        }
        let key = read_env(&cfg.key_env)
            .ok_or_else(|| err("peer-write key environment missing"))?
            .into_bytes();
        if !(32..=4096).contains(&key.len()) {
            return Err(err("peer-write key length must be 32..4096 bytes"));
        }
        let (endpoints, endpoint) = if roles.plans && !roles.data_only {
            if cfg.endpoint.is_some() || cfg.endpoint_env.is_some() || cfg.token_env.is_none() {
                return Err(err(
                    "authority peer-write requires endpoints/token_env only",
                ));
            }
            let endpoints = cfg
                .endpoints
                .clone()
                .ok_or_else(|| err("peer-write endpoints required"))?;
            if endpoints.is_empty() || endpoints.len() > 16 {
                return Err(err("peer-write endpoint count must be 1..16"));
            }
            let mut unique = BTreeSet::new();
            for url in &endpoints {
                canonical(url)?;
                if !unique.insert(url) {
                    return Err(err("duplicate peer-write endpoint"));
                }
            }
            (endpoints, None)
        } else if roles.data_only && !roles.plans {
            if cfg.endpoints.is_some() || cfg.token_env.is_some() {
                return Err(err("data peer-write forbids outgoing endpoints/token"));
            }
            let endpoint = match (&cfg.endpoint, &cfg.endpoint_env) {
                (Some(endpoint), None) => endpoint.clone(),
                (None, Some(name)) => {
                    read_env(name).ok_or_else(|| err("peer-write endpoint environment missing"))?
                }
                _ => {
                    return Err(err(
                        "data peer-write requires exactly one endpoint or endpoint_env",
                    ))
                }
            };
            canonical(&endpoint)?;
            (vec![], Some(endpoint))
        } else {
            return Err(err(
                "peer-write requires explicit authority or data-only role",
            ));
        };
        let token = cfg
            .token_env
            .as_ref()
            .map(|name| {
                read_env(name).ok_or_else(|| err("peer-write root token environment missing"))
            })
            .transpose()?;
        if token
            .as_ref()
            .is_some_and(|t| t.is_empty() || t.len() > 8192)
        {
            return Err(err("peer-write token length invalid"));
        }
        Ok(Self {
            scope: cfg.scope.clone(),
            key,
            token,
            endpoints,
            endpoint,
            page_bundles: cfg.page_bundles,
            page_pack_coalesce_us: cfg.page_pack_coalesce_us,
        })
    }
    pub fn authority(&self) -> bool {
        self.endpoint.is_none()
    }
    pub fn page_bundles(&self) -> bool {
        self.page_bundles
    }
    pub fn endpoints(&self) -> &[String] {
        &self.endpoints
    }
    pub fn token(&self) -> Option<&str> {
        self.token.as_deref()
    }
    pub fn validate_accounts(&self, accounts: &[Account]) -> Result<()> {
        if let Some(token) = &self.token {
            if !accounts
                .iter()
                .any(|a| a.id.uid == 0 && a.token.as_ref() == Some(token))
            {
                return Err(err(
                    "peer-write outgoing token must be an existing root bearer",
                ));
            }
        }
        Ok(())
    }
    fn sign(&self, hash: &str, peer: &str, expires: u64) -> String {
        let mut h =
            Hmac::<Sha256>::new_from_slice(&self.key).expect("HMAC accepts arbitrary key length");
        h.update(b"DTFS-PEER-WRITE-V1\0");
        h.update(&(CHUNK as u64).to_be_bytes());
        for field in [&self.scope, hash, peer] {
            h.update(&(field.len() as u32).to_be_bytes());
            h.update(field.as_bytes());
        }
        h.update(&expires.to_be_bytes());
        hex::encode(h.finalize().into_bytes())
    }
    pub fn verify(&self, receipt: &Receipt) -> Result<()> {
        if !self.authority() {
            return Err(err("data peer cannot authorize namespace commits"));
        }
        valid_hash(&receipt.hash)?;
        canonical(&receipt.peer)?;
        valid_hash(&receipt.mac)?;
        let now = now_ms()?;
        if receipt.expires_ms <= now || receipt.expires_ms > now.saturating_add(TTL_MS + 5000) {
            return Err(Error::new(
                libc::ESTALE,
                "peer-write receipt expired or clock invalid",
            ));
        }
        if crate::staged_backend::owner(&receipt.hash, &self.endpoints)
            != Some(receipt.peer.as_str())
        {
            return Err(Error::new(
                libc::EACCES,
                "receipt peer is not the configured hash owner",
            ));
        }
        let actual = hex::decode(&receipt.mac).map_err(|_| err("receipt MAC"))?;
        // HMAC verification compares tags without data-dependent early exit.
        let mut h = Hmac::<Sha256>::new_from_slice(&self.key).expect("HMAC key");
        h.update(b"DTFS-PEER-WRITE-V1\0");
        h.update(&(CHUNK as u64).to_be_bytes());
        for field in [&self.scope, receipt.hash.as_str(), receipt.peer.as_str()] {
            h.update(&(field.len() as u32).to_be_bytes());
            h.update(field.as_bytes());
        }
        h.update(&receipt.expires_ms.to_be_bytes());
        h.verify_slice(&actual)
            .map_err(|_| Error::new(libc::EACCES, "receipt MAC rejected"))
    }

    fn page_pack_mac(&self, receipt: &PagePackReceipt) -> Hmac<Sha256> {
        let mut h = Hmac::<Sha256>::new_from_slice(&self.key).expect("HMAC key");
        h.update(if receipt.location.is_some() {
            b"DTFS-PEER-PAGE-PACK-V2\0"
        } else {
            b"DTFS-PEER-PAGE-PACK-V1\0"
        });
        h.update(&(PAGE_BYTES as u64).to_be_bytes());
        for field in [&self.scope, &receipt.pack, &receipt.peer] {
            h.update(&(field.len() as u32).to_be_bytes());
            h.update(field.as_bytes());
        }
        h.update(&(receipt.pages.len() as u32).to_be_bytes());
        for page in &receipt.pages {
            h.update(page.as_bytes());
        }
        if let Some(location) = &receipt.location {
            h.update(location.pack.as_bytes());
            h.update(&location.offset.to_be_bytes());
        }
        h.update(&receipt.expires_ms.to_be_bytes());
        h
    }
}
fn err(message: &str) -> Error {
    Error::new(libc::EINVAL, message)
}
fn now_ms() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| err("clock before epoch"))?
        .as_millis()
        .try_into()
        .map_err(|_| err("clock overflow"))?)
}
pub fn valid_hash(hash: &str) -> Result<()> {
    if hash.len() != 64
        || !hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        Err(err("lowercase SHA256 required"))
    } else {
        Ok(())
    }
}
pub fn canonical(endpoint: &str) -> Result<()> {
    let url = reqwest::Url::parse(endpoint).map_err(|_| err("invalid peer URL"))?;
    if endpoint.len() > 512
        || url.origin().ascii_serialization() != endpoint
        || endpoint.ends_with('/')
        || !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(err("canonical HTTP(S) origin required"));
    }
    Ok(())
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub hash: String,
    pub peer: String,
    pub expires_ms: u64,
    pub mac: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Commit {
    pub ino: u64,
    pub offset: u64,
    #[serde(default)]
    pub fh: Option<u64>,
    pub receipt: Receipt,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PagePackReceipt {
    pub pack: String,
    pub peer: String,
    pub expires_ms: u64,
    pub pages: Vec<String>,
    pub mac: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) location: Option<page_pack::Location>,
}
impl PagePackReceipt {
    pub(super) fn stored_pack(&self) -> (&str, usize) {
        self.location.as_ref().map_or((&self.pack, 0), |location| {
            (&location.pack, location.offset as usize / PAGE_BYTES)
        })
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PagePackCommit {
    pub receipt: PagePackReceipt,
    pub writes: Vec<PagePackWrite>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PagePackWrite {
    pub ino: u64,
    #[serde(default)]
    pub fh: Option<u64>,
    pub offset: u64,
    pub page_index: usize,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Object {
    hash: String,
}
struct Entry {
    bytes: Option<Arc<Vec<u8>>>,
    durable: bool,
    busy: bool,
    attempts: u32,
    next: Instant,
    touched: Instant,
}
#[derive(Default)]
struct Ledger {
    entries: BTreeMap<String, Entry>,
    active: usize,
}
#[derive(Default)]
struct Metrics {
    stage: AtomicU64,
    staged: AtomicU64,
    uploads: AtomicU64,
    errors: AtomicU64,
    durable: AtomicU64,
    commits: AtomicU64,
    commit_bytes: AtomicU64,
    rejected: AtomicU64,
    flushes: AtomicU64,
    page_pack_puts: AtomicU64,
    page_pack_bytes: AtomicU64,
    page_pack_cohorts: AtomicU64,
    page_pack_commit_batches: AtomicU64,
    page_pack_commit_items: AtomicU64,
    page_pack_commit_bytes: AtomicU64,
}
pub struct Writes {
    pub settings: Settings,
    base: Arc<dyn Backend>,
    chunks: Arc<Chunks>,
    ledger: Mutex<Ledger>,
    changed: Condvar,
    pending_limit: usize,
    scratch: Arc<Budget>,
    page_collector: page_pack::Collector,
    metrics: Metrics,
}
impl Writes {
    pub fn new(
        settings: Settings,
        base: Arc<dyn Backend>,
        chunks: Arc<Chunks>,
        hot_bytes: u64,
        scratch: Arc<Budget>,
    ) -> Result<Arc<Self>> {
        let pending_limit = ((hot_bytes / 2 / CHUNK as u64) as usize).min(MAX_ROWS);
        if !settings.authority() && pending_limit == 0 {
            return Err(err(
                "data peer requires hot budget plus one chunk staging headroom",
            ));
        }
        let value = Arc::new(Self {
            settings,
            base,
            chunks,
            ledger: Mutex::new(Ledger::default()),
            changed: Condvar::new(),
            pending_limit,
            scratch,
            page_collector: page_pack::Collector::default(),
            metrics: Metrics::default(),
        });
        if !value.settings.authority() {
            for index in 0..LANES {
                let weak = Arc::downgrade(&value);
                std::thread::Builder::new()
                    .name(format!("dtfs-peer-put-{index}"))
                    .stack_size(512 * 1024)
                    .spawn(move || background(weak))?;
            }
        }
        Ok(value)
    }
    pub fn status(&self, value: &mut Value) {
        value["peer_write_commit"] = json!(self.settings.authority());
        value["peer_write_stage"] = json!(!self.settings.authority());
        value["peer_page_pack_stage"] =
            json!(self.settings.page_bundles() && !self.settings.authority());
        value["peer_page_pack_commit"] =
            json!(self.settings.page_bundles() && self.settings.authority());
        value["peer_page_pack_shared_commit"] = value["peer_page_pack_commit"].clone();
        value["peer_page_pack_shared_stage"] = json!(self.settings.page_pack_coalesce_us != 0);
        value["peer_write_scope"] = json!(self.settings.scope);
        if let Some(endpoint) = &self.settings.endpoint {
            value["peer_write_endpoint"] = json!(endpoint);
        }
    }
    pub fn stage(&self, bytes: Vec<u8>, expected: &str, id: &Identity) -> Result<Receipt> {
        root(id)?;
        if self.settings.authority() {
            return Err(Error::new(
                libc::EROFS,
                "authority cannot stage peer payload",
            ));
        }
        valid_hash(expected)?;
        if bytes.len() != CHUNK {
            return Err(err("peer-stage requires exactly one aligned 1MiB chunk"));
        }
        let verified = VerifiedPeerExtent::new(bytes, expected)?;
        self.metrics.stage.fetch_add(1, Ordering::Relaxed);
        let mut ledger = self
            .ledger
            .lock()
            .map_err(|_| err("peer ledger poisoned"))?;
        if !ledger.entries.contains_key(expected) {
            // Durable rows are discardable metadata: the shared backend retains the object.
            while ledger.entries.len() >= MAX_ROWS {
                let victim = ledger
                    .entries
                    .iter()
                    .filter(|(_, e)| e.durable && !e.busy)
                    .min_by_key(|(_, e)| e.touched)
                    .map(|(h, _)| h.clone());
                if let Some(hash) = victim {
                    ledger.entries.remove(&hash);
                } else {
                    return Err(Error::new(libc::EAGAIN, "peer stage ledger full"));
                }
            }
            if ledger
                .entries
                .values()
                .filter(|entry| !entry.durable)
                .count()
                >= self.pending_limit
            {
                return Err(Error::new(libc::EAGAIN, "peer pending byte budget full"));
            }
        }
        let hash = expected.to_owned();
        if !ledger.entries.get(expected).is_some_and(|e| e.durable) {
            self.chunks.stage_verified_peer_write(verified)?;
            let pinned = self.chunks.get(&hash)?;
            let existing = ledger.entries.entry(hash.clone()).or_insert(Entry {
                bytes: None,
                durable: false,
                busy: false,
                attempts: 0,
                next: Instant::now(),
                touched: Instant::now(),
            });
            existing.bytes = Some(pinned);
            existing.attempts = 0;
            existing.next = Instant::now();
        }
        let existing = ledger.entries.get_mut(&hash).expect("staged entry");
        existing.touched = Instant::now();
        drop(ledger);
        self.changed.notify_all();
        self.metrics
            .staged
            .fetch_add(CHUNK as u64, Ordering::Relaxed);
        let peer = self
            .settings
            .endpoint
            .as_ref()
            .expect("data endpoint")
            .clone();
        let expires_ms = now_ms()?
            .checked_add(TTL_MS)
            .ok_or_else(|| err("receipt clock overflow"))?;
        let mac = self.settings.sign(&hash, &peer, expires_ms);
        Ok(Receipt {
            hash,
            peer,
            expires_ms,
            mac,
        })
    }
    pub fn stage_page_pack(
        &self,
        bytes: Vec<u8>,
        expected: &str,
        id: &Identity,
        shared: bool,
    ) -> Result<PagePackReceipt> {
        root(id)?;
        if !self.settings.page_bundles() {
            return Err(Error::new(libc::EOPNOTSUPP, "peer page bundles disabled"));
        }
        let peer = self
            .settings
            .endpoint
            .as_ref()
            .ok_or_else(|| Error::new(libc::EROFS, "authority cannot stage peer page packs"))?;
        valid_hash(expected)?;
        let len = bytes.len();
        if len == 0 || len > PAGE_STAGE_MAX || len % PAGE_BYTES != 0 {
            return Err(err("peer page pack requires 1..32 aligned pages"));
        }
        let _scratch = self.scratch.reserve(len as u64 + 65536)?;
        if digest(&bytes) != expected {
            return Err(Error::new(libc::EIO, "peer page pack checksum mismatch"));
        }
        let mut pages = Vec::with_capacity(len / PAGE_BYTES);
        for page in bytes.chunks_exact(PAGE_BYTES) {
            let hash = digest(page);
            if pages.contains(&hash) {
                return Err(err("peer page pack contains duplicate pages"));
            }
            pages.push(hash);
        }
        let window = if shared {
            Duration::from_micros(self.settings.page_pack_coalesce_us)
        } else {
            Duration::ZERO
        };
        let location =
            self.page_collector
                .upload(bytes, expected, window, &self.scratch, |hash, body| {
                    self.base.put_owned(&format!("group-packs/{hash}"), body)?;
                    self.metrics.page_pack_puts.fetch_add(1, Ordering::Relaxed);
                    Ok(())
                })?;
        self.metrics
            .page_pack_cohorts
            .fetch_add(1, Ordering::Relaxed);
        self.metrics
            .page_pack_bytes
            .fetch_add(len as u64, Ordering::Relaxed);
        let mut receipt = PagePackReceipt {
            pack: expected.to_owned(),
            peer: peer.clone(),
            expires_ms: now_ms()?
                .checked_add(TTL_MS)
                .ok_or_else(|| err("peer page receipt clock overflow"))?,
            pages,
            mac: String::new(),
            location,
        };
        receipt.mac = hex::encode(
            self.settings
                .page_pack_mac(&receipt)
                .finalize()
                .into_bytes(),
        );
        Ok(receipt)
    }

    pub fn verify_page_pack(&self, commit: &PagePackCommit) -> Result<()> {
        if !self.settings.page_bundles() || !self.settings.authority() {
            return Err(Error::new(
                libc::EOPNOTSUPP,
                "peer page pack commits disabled",
            ));
        }
        let receipt = &commit.receipt;
        valid_hash(&receipt.pack)?;
        valid_hash(&receipt.mac)?;
        canonical(&receipt.peer)?;
        let now = now_ms()?;
        if receipt.expires_ms <= now || receipt.expires_ms > now.saturating_add(TTL_MS + 5000) {
            return Err(Error::new(
                libc::ESTALE,
                "peer page receipt expired or clock invalid",
            ));
        }
        if crate::staged_backend::owner(&receipt.pack, self.settings.endpoints())
            != Some(receipt.peer.as_str())
        {
            return Err(Error::new(libc::EACCES, "peer page receipt owner differs"));
        }
        let count = receipt.pages.len();
        if !(1..=MAX_PAGE_ITEMS).contains(&count)
            || !(1..=MAX_PAGE_ITEMS).contains(&commit.writes.len())
        {
            return Err(err("invalid peer page pack item count"));
        }
        if let Some(location) = &receipt.location {
            valid_hash(&location.pack)?;
            if location.offset % PAGE_BYTES as u64 != 0
                || location
                    .offset
                    .checked_add((count * PAGE_BYTES) as u64)
                    .is_none_or(|end| end > CHUNK as u64)
            {
                return Err(err("invalid shared peer page pack location"));
            }
        }
        let mut unique = BTreeSet::new();
        for page in &receipt.pages {
            valid_hash(page)?;
            if !unique.insert(page) {
                return Err(err("peer page receipt contains duplicate pages"));
            }
        }
        let mut referenced = [false; MAX_PAGE_ITEMS];
        for item in &commit.writes {
            if item.ino == 0
                || item.fh == Some(0)
                || item.offset % PAGE_BYTES as u64 != 0
                || item.offset.checked_add(PAGE_BYTES as u64).is_none()
                || item.page_index >= count
            {
                return Err(err("invalid peer page write record"));
            }
            referenced[item.page_index] = true;
        }
        if referenced[..count].contains(&false) {
            return Err(err("peer page receipt has unreferenced pages"));
        }
        let actual = hex::decode(&receipt.mac).map_err(|_| err("peer page receipt MAC"))?;
        self.settings
            .page_pack_mac(receipt)
            .verify_slice(&actual)
            .map_err(|_| Error::new(libc::EACCES, "peer page receipt MAC rejected"))
    }

    pub fn object(&self, body: &[u8], id: &Identity) -> Result<Vec<u8>> {
        root(id)?;
        let hash = parse_hash(body)?;
        if self.settings.authority() {
            return Err(Error::new(
                libc::EROFS,
                "authority is not a peer object endpoint",
            ));
        }
        let pin = {
            let ledger = self
                .ledger
                .lock()
                .map_err(|_| err("peer ledger poisoned"))?;
            ledger.entries.get(&hash).and_then(|e| e.bytes.clone())
        };
        let bytes = match pin {
            Some(p) => p,
            None => self.chunks.get(&hash)?,
        };
        if bytes.len() > CHUNK {
            return Err(Error::new(libc::EIO, "peer object exceeds chunk bound"));
        }
        Ok(bytes.as_ref().clone())
    }
    pub fn flush(&self, body: &[u8], id: &Identity) -> Result<()> {
        root(id)?;
        if self.settings.authority() {
            return Err(Error::new(
                libc::EROFS,
                "authority is not a peer flush endpoint",
            ));
        }
        let hash = parse_hash(body)?;
        self.metrics.flushes.fetch_add(1, Ordering::Relaxed);
        self.persist(&hash, true)
    }
    fn persist(&self, hash: &str, wait: bool) -> Result<()> {
        let _scratch = self.scratch.reserve(CHUNK as u64 + 65536)?;
        let deadline = Instant::now() + Duration::from_secs(20);
        let mut ledger = self
            .ledger
            .lock()
            .map_err(|_| err("peer ledger poisoned"))?;
        loop {
            let Some(entry) = ledger.entries.get(hash) else {
                drop(ledger);
                let data = self.base.get(&format!("chunks/{hash}"), CHUNK)?;
                if data.len() > CHUNK || digest(&data) != hash {
                    return Err(Error::new(
                        libc::EIO,
                        "existing durable object failed verification",
                    ));
                }
                return Ok(());
            };
            if entry.durable {
                return Ok(());
            }
            if !entry.busy && ledger.active < LANES {
                break;
            }
            if !wait || Instant::now() >= deadline {
                return Err(Error::new(libc::EAGAIN, "peer upload busy"));
            }
            let (next, timeout) = self
                .changed
                .wait_timeout(ledger, deadline.saturating_duration_since(Instant::now()))
                .map_err(|_| err("peer ledger poisoned"))?;
            ledger = next;
            if timeout.timed_out() {
                return Err(Error::new(libc::ETIMEDOUT, "peer flush wait deadline"));
            }
        }
        ledger.entries.get_mut(hash).expect("entry").busy = true;
        ledger.active += 1;
        drop(ledger);
        self.metrics.uploads.fetch_add(1, Ordering::Relaxed);
        let outcome = self.chunks.persist(hash);
        let mut ledger = self
            .ledger
            .lock()
            .map_err(|_| err("peer ledger poisoned"))?;
        ledger.active -= 1;
        if let Some(entry) = ledger.entries.get_mut(hash) {
            entry.busy = false;
            entry.attempts = entry.attempts.saturating_add(1);
            entry.next = Instant::now()
                + Duration::from_millis(100u64.saturating_mul(entry.attempts as u64).min(1000));
            if outcome.is_ok() {
                entry.durable = true;
                entry.bytes = None;
                self.metrics
                    .durable
                    .fetch_add(CHUNK as u64, Ordering::Relaxed);
            } else {
                self.metrics.errors.fetch_add(1, Ordering::Relaxed);
            }
        }
        drop(ledger);
        self.changed.notify_all();
        outcome
    }
    pub fn verify_commit(&self, receipt: &Receipt, id: &Identity) -> Result<()> {
        root(id)?;
        self.settings.verify(receipt).inspect_err(|_| {
            self.metrics.rejected.fetch_add(1, Ordering::Relaxed);
        })
    }
    pub fn committed(&self, size: usize) {
        self.metrics.commits.fetch_add(1, Ordering::Relaxed);
        self.metrics
            .commit_bytes
            .fetch_add(size as u64, Ordering::Relaxed);
    }
    pub fn committed_page(&self, size: usize) {
        self.committed(size);
        self.metrics
            .page_pack_commit_items
            .fetch_add(1, Ordering::Relaxed);
        self.metrics
            .page_pack_commit_bytes
            .fetch_add(size as u64, Ordering::Relaxed);
    }
    pub fn completed_page_batch(&self) {
        self.metrics
            .page_pack_commit_batches
            .fetch_add(1, Ordering::Relaxed);
    }
    pub fn metrics(&self, text: &mut String) {
        use std::fmt::Write;
        let ledger = self.ledger.lock().unwrap_or_else(|e| e.into_inner());
        let pending = ledger.entries.values().filter(|e| !e.durable).count();
        let _=writeln!(text,"dtfs_peer_write_stage_requests_total {}\ndtfs_peer_write_staged_bytes_total {}\ndtfs_peer_write_upload_attempts_total {}\ndtfs_peer_write_upload_errors_total {}\ndtfs_peer_write_durable_bytes_total {}\ndtfs_peer_write_commit_total {}\ndtfs_peer_write_commit_bytes_total {}\ndtfs_peer_write_receipt_rejections_total {}\ndtfs_peer_write_flush_requests_total {}\ndtfs_peer_write_pending_objects {}\ndtfs_peer_write_pending_bytes {}",self.metrics.stage.load(Ordering::Relaxed),self.metrics.staged.load(Ordering::Relaxed),self.metrics.uploads.load(Ordering::Relaxed),self.metrics.errors.load(Ordering::Relaxed),self.metrics.durable.load(Ordering::Relaxed),self.metrics.commits.load(Ordering::Relaxed),self.metrics.commit_bytes.load(Ordering::Relaxed),self.metrics.rejected.load(Ordering::Relaxed),self.metrics.flushes.load(Ordering::Relaxed),pending,pending*CHUNK);
        let _ = writeln!(
            text,
            concat!(
                "dtfs_peer_page_pack_puts_total {}\n",
                "dtfs_peer_page_pack_durable_bytes_total {}\n",
                "dtfs_peer_page_pack_durable_cohorts_total {}\n",
                "dtfs_peer_page_pack_commit_batches_total {}\n",
                "dtfs_peer_page_pack_commit_items_total {}\n",
                "dtfs_peer_page_pack_commit_bytes_total {}",
            ),
            self.metrics.page_pack_puts.load(Ordering::Relaxed),
            self.metrics.page_pack_bytes.load(Ordering::Relaxed),
            self.metrics.page_pack_cohorts.load(Ordering::Relaxed),
            self.metrics
                .page_pack_commit_batches
                .load(Ordering::Relaxed),
            self.metrics.page_pack_commit_items.load(Ordering::Relaxed),
            self.metrics.page_pack_commit_bytes.load(Ordering::Relaxed),
        );
    }
}
fn parse_hash(body: &[u8]) -> Result<String> {
    if body.len() > 4096 {
        return Err(err("peer control bound"));
    }
    let object: Object =
        serde_json::from_slice(body).map_err(|_| err("invalid peer object control"))?;
    valid_hash(&object.hash)?;
    Ok(object.hash)
}
fn root(id: &Identity) -> Result<()> {
    if id.uid != 0 {
        Err(Error::new(
            libc::EACCES,
            "peer writes require existing root bearer",
        ))
    } else {
        Ok(())
    }
}
fn background(weak: Weak<Writes>) {
    loop {
        let Some(peer) = weak.upgrade() else { return };
        let next = {
            let ledger = match peer.ledger.lock() {
                Ok(l) => l,
                Err(_) => return,
            };
            ledger
                .entries
                .iter()
                .find(|(_, e)| {
                    !e.durable && !e.busy && e.attempts < RETRIES && e.next <= Instant::now()
                })
                .map(|(h, _)| h.clone())
        };
        if let Some(hash) = next {
            let _ = peer.persist(&hash, false);
        }
        drop(peer);
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_peer_loads_exactly_one_canonical_advertised_endpoint() {
        const ENDPOINT: &str = "http://10.20.30.40:7900";
        let read_env = |name: &str| match name {
            "KEY" => Some("a".repeat(32)),
            "TOKEN" => Some("fixture-token".into()),
            "POD_ORIGIN" => Some(ENDPOINT.into()),
            "NONCANONICAL_ORIGIN" => Some(format!("{ENDPOINT}/")),
            "EMPTY_ORIGIN" => Some(String::new()),
            _ => None,
        };
        let data = Roles {
            plans: false,
            data_only: true,
        };
        let load = |mut config: Value, roles| {
            config["scope"] = json!("fixture");
            config["key_env"] = json!("KEY");
            let cfg = serde_json::from_value(config).unwrap();
            Settings::load_with_env(&cfg, roles, read_env)
        };
        for config in [
            json!({"endpoint": ENDPOINT}),
            json!({"endpoint_env": "POD_ORIGIN"}),
        ] {
            let loaded = load(config, data).unwrap();
            assert!(!loaded.authority());
            assert_eq!(loaded.endpoint.as_deref(), Some(ENDPOINT));
        }

        let exclusive = "data peer-write requires exactly one endpoint or endpoint_env";
        for (config, message) in [
            (json!({}), exclusive),
            (
                json!({"endpoint": ENDPOINT, "endpoint_env": "POD_ORIGIN"}),
                exclusive,
            ),
            (
                json!({"endpoint_env": "MISSING_ORIGIN"}),
                "peer-write endpoint environment missing",
            ),
            (
                json!({"endpoint_env": "NONCANONICAL_ORIGIN"}),
                "canonical HTTP(S) origin required",
            ),
            (json!({"endpoint_env": "EMPTY_ORIGIN"}), "invalid peer URL"),
        ] {
            let error = load(config, data).err().unwrap();
            assert_eq!(error.code, libc::EINVAL);
            assert_eq!(error.message, message);
        }

        let authority = Roles {
            plans: true,
            data_only: false,
        };
        let mut config = json!({"endpoints": [ENDPOINT], "token_env": "TOKEN"});
        assert!(load(config.clone(), authority).unwrap().authority());
        config["endpoint_env"] = json!("POD_ORIGIN");
        let error = load(config, authority).err().unwrap();
        assert_eq!(error.code, libc::EINVAL);
        assert_eq!(
            error.message,
            "authority peer-write requires endpoints/token_env only"
        );
    }

    fn settings() -> Settings {
        Settings {
            scope: "private-test".into(),
            key: vec![73; 32],
            token: Some("test-root-token".into()),
            endpoints: vec![
                "http://127.0.0.1:4001".into(),
                "http://127.0.0.1:4002".into(),
            ],
            endpoint: None,
            page_bundles: false,
            page_pack_coalesce_us: 0,
        }
    }
    fn receipt(s: &Settings) -> Receipt {
        let hash = "ab".repeat(32);
        let peer = crate::staged_backend::owner(&hash, &s.endpoints)
            .unwrap()
            .to_owned();
        let expires_ms = now_ms().unwrap() + TTL_MS;
        Receipt {
            mac: s.sign(&hash, &peer, expires_ms),
            hash,
            peer,
            expires_ms,
        }
    }
    #[test]
    fn receipt_binds_scope_hash_owner_and_expiry() {
        let s = settings();
        let r = receipt(&s);
        s.verify(&r).unwrap();
        let mut changed = r.clone();
        changed.hash = "cd".repeat(32);
        assert!(s.verify(&changed).is_err());
        let mut changed = r.clone();
        changed.expires_ms = 1;
        assert_eq!(s.verify(&changed).unwrap_err().code, libc::ESTALE);
        let mut changed = r.clone();
        changed.mac = "00".repeat(32);
        assert_eq!(s.verify(&changed).unwrap_err().code, libc::EACCES);
        let mut other = s.clone();
        other.scope = "different".into();
        assert!(other.verify(&r).is_err());
        let mut peer = s.clone();
        peer.endpoint = Some(r.peer.clone());
        assert!(peer.verify(&r).is_err());
    }
    #[test]
    fn page_pack_receipt_requires_one_successful_durable_put_and_binds_page_order() {
        #[derive(Default)]
        struct Probe {
            puts: Mutex<Vec<(String, Vec<u8>)>>,
            fail: std::sync::atomic::AtomicBool,
        }
        impl Backend for Probe {
            fn get(&self, _: &str, _: usize) -> Result<Vec<u8>> {
                unreachable!("page stage does not read the backend")
            }
            fn put(&self, key: &str, bytes: &[u8]) -> Result<()> {
                if self.fail.swap(false, Ordering::Relaxed) {
                    return Err(Error::new(libc::EIO, "test pack PUT failure"));
                }
                self.puts
                    .lock()
                    .unwrap()
                    .push((key.to_owned(), bytes.to_vec()));
                Ok(())
            }
            fn name(&self) -> &str {
                "page-pack-probe"
            }
        }

        let mut authority = settings();
        authority.page_bundles = true;
        let body = [[1; PAGE_BYTES], [2; PAGE_BYTES]].concat();
        let pack = digest(&body);
        let mut peer = authority.clone();
        peer.endpoint =
            crate::staged_backend::owner(&pack, &authority.endpoints).map(str::to_owned);
        peer.endpoints.clear();
        let base = Arc::new(Probe::default());
        let dir = std::env::temp_dir().join(format!(
            "dtfs-peer-page-pack-{}-{}",
            std::process::id(),
            dtfs_core::now_ns()
        ));
        let hot = (4 * CHUNK) as u64;
        let chunks = Arc::new(Chunks::new(dir.clone(), base.clone(), hot, hot).unwrap());
        let scratch = Budget::new(CHUNK as u64);
        let data = Writes::new(peer, base.clone(), chunks.clone(), hot, scratch.clone()).unwrap();
        let authority = Writes::new(authority, base.clone(), chunks, hot, scratch).unwrap();
        let root = Identity::root();
        base.fail.store(true, Ordering::Relaxed);
        assert_eq!(
            data.stage_page_pack(body.clone(), &pack, &root, false)
                .unwrap_err()
                .code,
            libc::EIO
        );
        assert_eq!(data.metrics.page_pack_puts.load(Ordering::Relaxed), 0);
        let receipt = data
            .stage_page_pack(body.clone(), &pack, &root, false)
            .unwrap();
        assert_eq!(
            *base.puts.lock().unwrap(),
            [(format!("group-packs/{pack}"), body)]
        );
        assert_eq!(
            receipt.pages,
            [digest(&[1; PAGE_BYTES]), digest(&[2; PAGE_BYTES])]
        );
        assert!(data.ledger.lock().unwrap().entries.is_empty());
        let mut commit = PagePackCommit {
            receipt,
            writes: (0..2)
                .map(|page_index| PagePackWrite {
                    ino: 1,
                    fh: Some(2),
                    offset: 0,
                    page_index,
                })
                .collect(),
        };
        authority.verify_page_pack(&commit).unwrap();
        authority.committed_page(PAGE_BYTES);
        let mut metrics = String::new();
        authority.metrics(&mut metrics);
        assert!(metrics.contains("dtfs_peer_write_commit_total 1\n"));
        assert!(metrics.contains("dtfs_peer_page_pack_commit_items_total 1\n"));
        assert!(metrics.contains("dtfs_peer_page_pack_commit_bytes_total 4096\n"));
        commit.receipt.pages.swap(0, 1);
        assert_eq!(
            authority.verify_page_pack(&commit).unwrap_err().code,
            libc::EACCES
        );
        commit.receipt.pages.swap(0, 1);
        commit.writes[1].page_index = 0;
        assert_eq!(
            authority.verify_page_pack(&commit).unwrap_err().code,
            libc::EINVAL
        );
        commit.writes[1].page_index = 1;
        let shared_pack = "b".repeat(64);
        commit.receipt.location = Some(page_pack::Location {
            pack: shared_pack.clone(),
            offset: PAGE_BYTES as u64,
        });
        assert_eq!(
            authority.verify_page_pack(&commit).unwrap_err().code,
            libc::EACCES
        );
        commit.receipt.mac = hex::encode(
            authority
                .settings
                .page_pack_mac(&commit.receipt)
                .finalize()
                .into_bytes(),
        );
        authority.verify_page_pack(&commit).unwrap();
        assert_eq!(commit.receipt.stored_pack(), (shared_pack.as_str(), 1));
        commit.receipt.location.as_mut().unwrap().offset += PAGE_BYTES as u64;
        assert_eq!(
            authority.verify_page_pack(&commit).unwrap_err().code,
            libc::EACCES
        );
        commit.receipt.location.as_mut().unwrap().offset = CHUNK as u64;
        assert_eq!(
            authority.verify_page_pack(&commit).unwrap_err().code,
            libc::EINVAL
        );
        commit.receipt.expires_ms = 1;
        assert_eq!(
            authority.verify_page_pack(&commit).unwrap_err().code,
            libc::ESTALE
        );
        drop(data);
        drop(authority);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn canonical_origins_and_bounded_hash_controls() {
        let mut config = json!({"scope":"private-test","key_env":"TEST_PEER_KEY"});
        assert!(
            !serde_json::from_value::<Config>(config.clone())
                .unwrap()
                .page_bundles
        );
        config["page_bundles"] = json!(false);
        assert!(
            !serde_json::from_value::<Config>(config.clone())
                .unwrap()
                .page_bundles
        );
        config["page_bundles"] = json!(true);
        assert!(
            serde_json::from_value::<Config>(config)
                .unwrap()
                .page_bundles
        );
        for good in ["http://127.0.0.1:4001", "https://example.com"] {
            canonical(good).unwrap();
        }
        for bad in [
            "http://EXAMPLE.com",
            "http://example.com:80",
            "http://example.com/",
            "http://u:p@example.com",
            "http://example.com/path",
            "http://example.com?x",
        ] {
            assert!(canonical(bad).is_err(), "{bad}");
        }
        assert!(parse_hash(br#"{"hash":"bad"}"#).is_err());
        assert!(parse_hash(&vec![b' '; 4097]).is_err());
        assert!(root(&Identity {
            uid: 1000,
            gid: 1000,
            groups: vec![]
        })
        .is_err());
        assert!(serde_json::from_value::<Commit>(
            json!({"ino":1,"offset":0,"receipt":receipt(&settings()),"extra":true})
        )
        .is_err());
    }
}
