//! UC-031 A22: configurable dedup fingerprints, block compression and the
//! memory-resident / backend block stores built on top of them.
//!
//! Invariants (see `todo/dedup-compression-eval-2026-11-11.md`):
//! - **Storage identity stays SHA-256.** Object names (`chunks/<sha256>`,
//!   `group-packs/<sha256>`, `dedup-blocks/<sha256>`) and checkpoint
//!   references remain SHA-256 digests, so global single-copy semantics and
//!   mark-sweep GC are unchanged. Alternate fingerprints are dedup *index*
//!   accelerators: a candidate hit is only reused after the caller proves byte
//!   equality (memcmp of resident plaintext), never on the fingerprint alone
//!   (the ZFS `dedup_fast` lesson).
//! - **Compression is transparent.** `encode` may return the plain bytes
//!   unchanged (algorithm "none", or incompressible input); `decode` accepts
//!   both self-describing (`DTFSB1`) objects and raw bytes.
//! - **Blocks align to 4 MiB** (`BLOCK_BYTES`) — the BOS block / extent-pack
//!   write unit. Small records are packed by `BlockBuilder`; the packed block
//!   is then addressed by the SHA-256 of its *plaintext*, exactly like a chunk.

use crate::{
    budget::{Budget, Reservation},
    storage::{digest, Backend},
    Error, Result,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
};
use xxhash_rust::xxh3;

/// Compression block granularity: 4 MiB, aligned with the BOS block and
/// extent-pack write unit. Individual dedup identity stays at the 1 MiB chunk
/// (or per-record) layer above it.
pub const BLOCK_BYTES: usize = 4 * 1024 * 1024;
/// Smallest encodable block. Blocks are page aligned like every storage object.
pub const MIN_BLOCK_BYTES: usize = 4096;
/// Backend key prefix for compressed block objects. Content-addressed, so the
/// key space is listable; the current GC planner treats unknown classes as
/// ineligible (never deleted), and adopting the class into `gc.rs` plus the
/// root closure is a wiring step (see the A22 report).
pub const STORE_PREFIX: &str = "dedup-blocks";
/// Largest dictionary accepted from config.
pub const MAX_DICTIONARY_BYTES: usize = 1 << 20;
const MAGIC: &[u8; 6] = b"DTFSB1";
const HEADER_LEN: usize = 6 + 1 + 1 + 4 + 4 + 8;
const ALGO_LZ4: u8 = 1;
const ALGO_ZSTD: u8 = 2;
const ALGO_ZSTD_DICT: u8 = 3;
/// Encoded objects never exceed the plaintext plus our fixed header (an
/// incompressible block falls back to raw), so this bound covers every decode.
const DECODE_BOUND: usize = BLOCK_BYTES + HEADER_LEN;

/// Hash engine for the dedup *index* (and for standalone fingerprinting).
/// SHA-256 is the only engine allowed to name stored objects; the others are
/// verified by the caller before a duplicate is reused.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Fingerprint {
    #[default]
    Sha256,
    Blake3,
    Xxh3,
}

impl Fingerprint {
    pub fn name(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
            Self::Blake3 => "blake3",
            Self::Xxh3 => "xxh3",
        }
    }
    /// Cryptographic fingerprints resist adversarial collisions; the xxh3
    /// index is non-cryptographic and must never decide identity on its own.
    pub fn cryptographic(self) -> bool {
        !matches!(self, Self::Xxh3)
    }
    /// 32-byte fingerprint. xxh3 contributes its 128-bit result zero-extended;
    /// the remaining zero bytes are not collision domain.
    pub fn digest(self, bytes: &[u8]) -> [u8; 32] {
        match self {
            Self::Sha256 => {
                let mut out = [0u8; 32];
                out.copy_from_slice(&Sha256::digest(bytes));
                out
            }
            Self::Blake3 => *blake3::hash(bytes).as_bytes(),
            Self::Xxh3 => {
                let mut out = [0u8; 32];
                out[..16].copy_from_slice(&xxh3::xxh3_128(bytes).to_le_bytes());
                out
            }
        }
    }
    /// 64 lowercase hex characters for every engine, so index keys and logs
    /// share one shape.
    pub fn hex(self, bytes: &[u8]) -> String {
        hex::encode(self.digest(bytes))
    }
}

/// Compression engine for the encoded block envelope.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Compression {
    /// Pass through unchanged (transparent, zero CPU).
    #[default]
    None,
    Lz4,
    Zstd,
}

impl Compression {
    pub fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Lz4 => "lz4",
            Self::Zstd => "zstd",
        }
    }
}

fn default_level() -> i32 {
    3
}

fn default_block_bytes() -> usize {
    BLOCK_BYTES
}

/// Dedup/compression configuration. The `Default` impl is the storage-path
/// default chosen by the A22 evaluation (SHA-256 identity + zstd level 3 on
/// 4 MiB blocks); hot memory tiers use [`Config::memory_hot`] (no compression)
/// and 4 KiB random/page paths stay at [`Config::identity`].
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub fingerprint: Fingerprint,
    #[serde(default = "default_zstd")]
    pub compression: Compression,
    /// zstd level 1..=22; must be 0 for `none`/`lz4`.
    #[serde(default = "default_level")]
    pub level: i32,
    #[serde(default)]
    pub dictionary_file: Option<PathBuf>,
    /// Hex-encoded dictionary bytes (tests and single-line configs).
    #[serde(default)]
    pub dictionary_hex: Option<String>,
    /// Encoding granularity; page aligned, at most [`BLOCK_BYTES`].
    #[serde(default = "default_block_bytes")]
    pub block_bytes: usize,
}

fn default_zstd() -> Compression {
    Compression::Zstd
}

impl Default for Config {
    fn default() -> Self {
        Self {
            fingerprint: Fingerprint::Sha256,
            compression: Compression::Zstd,
            level: 3,
            dictionary_file: None,
            dictionary_hex: None,
            block_bytes: BLOCK_BYTES,
        }
    }
}

impl Config {
    /// Uncompressed passthrough with SHA-256 identity (cold compat default).
    pub fn identity() -> Self {
        Self {
            compression: Compression::None,
            level: 0,
            ..Self::default()
        }
    }
    /// Hot memory residency: reads must not pay decompression, so plaintext.
    pub fn memory_hot() -> Self {
        Self::identity()
    }
    pub fn validate(&self) -> Result<()> {
        if self.block_bytes < MIN_BLOCK_BYTES
            || self.block_bytes > BLOCK_BYTES
            || self.block_bytes % MIN_BLOCK_BYTES != 0
        {
            return Err(Error::new(
                libc::EINVAL,
                "dedup block_bytes must be page aligned and <= 4 MiB",
            ));
        }
        match self.compression {
            Compression::None | Compression::Lz4 => {
                if self.level != 0 {
                    return Err(Error::new(
                        libc::EINVAL,
                        "dedup level must be 0 for none/lz4",
                    ));
                }
            }
            Compression::Zstd => {
                if !(1..=22).contains(&self.level) {
                    return Err(Error::new(
                        libc::EINVAL,
                        "zstd level must be within 1..=22",
                    ));
                }
            }
        }
        if self.dictionary_file.is_some() && self.dictionary_hex.is_some() {
            return Err(Error::new(
                libc::EINVAL,
                "dedup dictionary_file and dictionary_hex are exclusive",
            ));
        }
        if (self.dictionary_file.is_some() || self.dictionary_hex.is_some())
            && self.compression != Compression::Zstd
        {
            return Err(Error::new(
                libc::EINVAL,
                "dedup dictionary requires zstd",
            ));
        }
        Ok(())
    }
    /// Load and validate the configured zstd dictionary, if any.
    pub fn load_dictionary(&self) -> Result<Option<Dictionary>> {
        let bytes = match (&self.dictionary_file, &self.dictionary_hex) {
            (None, None) => return Ok(None),
            (Some(path), None) => {
                let meta = std::fs::metadata(path)?;
                if meta.len() > MAX_DICTIONARY_BYTES as u64 {
                    return Err(Error::new(libc::EFBIG, "dedup dictionary too large"));
                }
                std::fs::read(path)?
            }
            (None, Some(hex)) => hex::decode(hex)
                .map_err(|_| Error::new(libc::EINVAL, "dedup dictionary_hex is not hex"))?,
            (Some(_), Some(_)) => {
                return Err(Error::new(
                    libc::EINVAL,
                    "dedup dictionary_file and dictionary_hex are exclusive",
                ))
            }
        };
        Dictionary::new(bytes).map(Some)
    }
}

/// A zstd compression dictionary plus the 32-bit id embedded in encoded blocks
/// so a mismatched dictionary fails loudly instead of decoding garbage.
#[derive(Clone, Debug)]
pub struct Dictionary {
    bytes: Arc<Vec<u8>>,
    id: u32,
}

impl Dictionary {
    pub fn new(bytes: Vec<u8>) -> Result<Self> {
        if bytes.is_empty() || bytes.len() > MAX_DICTIONARY_BYTES {
            return Err(Error::new(
                libc::EINVAL,
                "dedup dictionary size outside 1..=1 MiB",
            ));
        }
        let id = xxh3::xxh3_64(&bytes) as u32;
        Ok(Self {
            bytes: Arc::new(bytes),
            id,
        })
    }
    pub fn id(&self) -> u32 {
        self.id
    }
    pub fn len(&self) -> usize {
        self.bytes.len()
    }
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// Train a zstd dictionary (`zstd --train` equivalent) over sample records.
/// Build artifacts share headers/tables, so a dictionary trained on one build
/// generation pays for the next ones (see the A22 report).
pub fn train_dictionary(samples: &[Vec<u8>], max_bytes: usize) -> Result<Dictionary> {
    if samples.len() < 8 {
        return Err(Error::new(
            libc::EINVAL,
            "dictionary training needs at least 8 samples",
        ));
    }
    let refs: Vec<&[u8]> = samples.iter().map(Vec::as_slice).collect();
    let bytes = zstd::dict::from_samples(&refs, max_bytes)
        .map_err(|_| Error::new(libc::EIO, "zstd dictionary training failed"))?;
    Dictionary::new(bytes)
}

struct Header {
    algo: u8,
    plain_len: usize,
    dict_id: u32,
    checksum: u64,
}

impl Header {
    fn parse(stored: &[u8]) -> Result<Option<Header>> {
        if !stored.starts_with(MAGIC) {
            return Ok(None);
        }
        if stored.len() < HEADER_LEN {
            return Err(Error::new(libc::EIO, "truncated dedup block header"));
        }
        let algo = stored[6];
        let plain_len = u32::from_le_bytes(stored[8..12].try_into().expect("fixed header")) as usize;
        let dict_id = u32::from_le_bytes(stored[12..16].try_into().expect("fixed header"));
        let checksum = u64::from_le_bytes(stored[16..24].try_into().expect("fixed header"));
        if !matches!(algo, ALGO_LZ4 | ALGO_ZSTD | ALGO_ZSTD_DICT) {
            return Err(Error::new(libc::EIO, "unknown dedup block algorithm"));
        }
        if plain_len > BLOCK_BYTES {
            return Err(Error::new(libc::EIO, "dedup block length beyond bound"));
        }
        Ok(Some(Header {
            algo,
            plain_len,
            dict_id,
            checksum,
        }))
    }
}

/// Self-describing block codec. One instance is immutable and shareable.
pub struct BlockCodec {
    config: Config,
    dictionary: Option<Dictionary>,
}

impl BlockCodec {
    pub fn new(config: Config) -> Result<Self> {
        config.validate()?;
        let dictionary = config.load_dictionary()?;
        Ok(Self { config, dictionary })
    }
    pub fn config(&self) -> &Config {
        &self.config
    }
    pub fn dictionary(&self) -> Option<&Dictionary> {
        self.dictionary.as_ref()
    }
    /// Encode one block (at most [`BLOCK_BYTES`]). Returns the plain bytes
    /// unchanged when compression is disabled or the result would not shrink.
    pub fn encode(&self, plain: &[u8]) -> Result<Vec<u8>> {
        if plain.len() > BLOCK_BYTES {
            return Err(Error::new(libc::EFBIG, "dedup block exceeds 4 MiB"));
        }
        match self.config.compression {
            Compression::None => Ok(plain.to_vec()),
            Compression::Lz4 => {
                let body = lz4_flex::block::compress_prepend_size(plain);
                Ok(self.finish(ALGO_LZ4, 0, body, plain))
            }
            Compression::Zstd => match &self.dictionary {
                Some(dictionary) => {
                    let body = zstd::bulk::Compressor::with_dictionary(
                        self.config.level,
                        dictionary.as_bytes(),
                    )
                    .and_then(|mut compressor| compressor.compress(plain))?;
                    Ok(self.finish(ALGO_ZSTD_DICT, dictionary.id(), body, plain))
                }
                None => {
                    let body = zstd::bulk::compress(plain, self.config.level)?;
                    Ok(self.finish(ALGO_ZSTD, 0, body, plain))
                }
            },
        }
    }
    fn finish(&self, algo: u8, dict_id: u32, body: Vec<u8>, plain: &[u8]) -> Vec<u8> {
        if body.len() + HEADER_LEN >= plain.len() {
            // Incompressible: store raw. decode() passes raw bytes through.
            return plain.to_vec();
        }
        let mut out = Vec::with_capacity(HEADER_LEN + body.len());
        out.extend_from_slice(MAGIC);
        out.push(algo);
        out.push(0);
        out.extend_from_slice(&(plain.len() as u32).to_le_bytes());
        out.extend_from_slice(&dict_id.to_le_bytes());
        out.extend_from_slice(&xxh3::xxh3_64(plain).to_le_bytes());
        out.extend_from_slice(&body);
        out
    }
    /// Decode a stored object back to plaintext. Raw objects (no `DTFSB1`
    /// magic) pass through unchanged; encoded objects are length- and
    /// checksum-verified.
    pub fn decode(&self, stored: &[u8]) -> Result<Vec<u8>> {
        let Some(header) = Header::parse(stored)? else {
            return Ok(stored.to_vec());
        };
        let body = &stored[HEADER_LEN..];
        let plain = match header.algo {
            ALGO_LZ4 => {
                if header.dict_id != 0 {
                    return Err(Error::new(libc::EIO, "lz4 block carries a dictionary id"));
                }
                lz4_flex::block::decompress_size_prepended(body)
                    .map_err(|_| Error::new(libc::EIO, "lz4 block decompression failed"))?
            }
            ALGO_ZSTD => {
                if header.dict_id != 0 {
                    return Err(Error::new(libc::EIO, "zstd block carries a dictionary id"));
                }
                zstd::bulk::decompress(body, header.plain_len)
                    .map_err(|_| Error::new(libc::EIO, "zstd block decompression failed"))?
            }
            ALGO_ZSTD_DICT => {
                let dictionary = self
                    .dictionary
                    .as_ref()
                    .ok_or_else(|| Error::new(libc::EINVAL, "block needs a zstd dictionary"))?;
                if dictionary.id() != header.dict_id {
                    return Err(Error::new(libc::EINVAL, "zstd dictionary id mismatch"));
                }
                zstd::bulk::Decompressor::with_dictionary(dictionary.as_bytes())
                    .and_then(|mut decompressor| decompressor.decompress(body, header.plain_len))
                    .map_err(|_| Error::new(libc::EIO, "zstd dictionary decompression failed"))?
            }
            _ => return Err(Error::new(libc::EIO, "unknown dedup block algorithm")),
        };
        if plain.len() != header.plain_len {
            return Err(Error::new(libc::EIO, "dedup block length mismatch"));
        }
        if xxh3::xxh3_64(&plain) != header.checksum {
            return Err(Error::new(libc::EIO, "dedup block checksum mismatch"));
        }
        Ok(plain)
    }
}

pub fn is_encoded(stored: &[u8]) -> bool {
    stored.starts_with(MAGIC)
}

fn valid_prefix(prefix: &str) -> bool {
    !prefix.is_empty()
        && !prefix.starts_with('/')
        && !prefix.contains("..")
        && prefix
            .split('/')
            .all(|segment| !segment.is_empty() && segment != "." )
}

/// Content-addressed block store over the existing `Backend` trait. Objects
/// are named `dedup-blocks/<sha256-of-plaintext>`; a PUT is skipped when the
/// object already exists (global single-copy), and every read re-verifies the
/// plaintext digest.
pub struct BlockStore {
    codec: BlockCodec,
    prefix: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoredBlock {
    pub id: String,
    /// Encoded object length; 0 when the PUT was skipped as a duplicate.
    pub encoded_len: usize,
    pub dedup_skipped: bool,
}

impl BlockStore {
    pub fn new(config: Config) -> Result<Self> {
        Self::with_prefix(config, STORE_PREFIX)
    }
    pub fn with_prefix(config: Config, prefix: &str) -> Result<Self> {
        if !valid_prefix(prefix) {
            return Err(Error::new(libc::EINVAL, "invalid dedup block prefix"));
        }
        Ok(Self {
            codec: BlockCodec::new(config)?,
            prefix: prefix.trim_end_matches('/').to_string(),
        })
    }
    pub fn codec(&self) -> &BlockCodec {
        &self.codec
    }
    fn key(&self, id: &str) -> Result<String> {
        if id.len() != 64 || !id.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err(Error::new(libc::EINVAL, "invalid dedup block id"));
        }
        Ok(format!("{}/{id}", self.prefix))
    }
    pub fn put(&self, backend: &dyn Backend, plain: &[u8]) -> Result<StoredBlock> {
        if plain.is_empty() {
            return Err(Error::new(libc::EINVAL, "empty dedup block"));
        }
        let id = digest(plain);
        let key = self.key(&id)?;
        if backend.exists(&key)? {
            return Ok(StoredBlock {
                id,
                encoded_len: 0,
                dedup_skipped: true,
            });
        }
        let encoded = self.codec.encode(plain)?;
        let encoded_len = encoded.len();
        backend.put_owned(&key, encoded)?;
        Ok(StoredBlock {
            id,
            encoded_len,
            dedup_skipped: false,
        })
    }
    pub fn get(&self, backend: &dyn Backend, id: &str) -> Result<Vec<u8>> {
        let key = self.key(id)?;
        let stored = backend.get(&key, DECODE_BOUND)?;
        let plain = self.codec.decode(&stored)?;
        if digest(&plain) != id {
            return Err(Error::new(libc::EIO, "dedup block content mismatch"));
        }
        Ok(plain)
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct StoreStats {
    pub puts: u64,
    pub dedup_hits: u64,
    pub dedup_bytes: u64,
    pub stored_bytes: u64,
    pub logical_bytes: u64,
    pub gets: u64,
    pub get_bytes: u64,
}

#[derive(Default)]
struct StoreCounters {
    puts: AtomicU64,
    dedup_hits: AtomicU64,
    dedup_bytes: AtomicU64,
    stored_bytes: AtomicU64,
    logical_bytes: AtomicU64,
    gets: AtomicU64,
    get_bytes: AtomicU64,
}

impl StoreCounters {
    fn snapshot(&self) -> StoreStats {
        StoreStats {
            puts: self.puts.load(Ordering::Relaxed),
            dedup_hits: self.dedup_hits.load(Ordering::Relaxed),
            dedup_bytes: self.dedup_bytes.load(Ordering::Relaxed),
            stored_bytes: self.stored_bytes.load(Ordering::Relaxed),
            logical_bytes: self.logical_bytes.load(Ordering::Relaxed),
            gets: self.gets.load(Ordering::Relaxed),
            get_bytes: self.get_bytes.load(Ordering::Relaxed),
        }
    }
}

struct MemEntry {
    encoded: Arc<Vec<u8>>,
    fingerprint: [u8; 32],
    plain_len: usize,
    _reservation: Reservation,
}

#[derive(Default)]
struct MemState {
    entries: BTreeMap<String, MemEntry>,
    buckets: BTreeMap<[u8; 32], Vec<String>>,
}

/// Memory-resident block store: blocks are held compressed (or raw when the
/// codec says so), deduplicated by the SHA-256 of their plaintext, and charged
/// to an admission budget by their *stored* size — the memory saving is real,
/// not just nominal. `candidates` exposes the configured fingerprint index for
/// callers that can verify a hit against resident plaintext (client shared
/// pools).
pub struct MemBlockStore {
    codec: BlockCodec,
    budget: Arc<Budget>,
    state: Mutex<MemState>,
    counters: StoreCounters,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MemPut {
    pub id: String,
    /// False when an identical block was already resident.
    pub inserted: bool,
}

impl MemBlockStore {
    pub fn new(config: Config, budget: Arc<Budget>) -> Result<Self> {
        let codec = BlockCodec::new(config)?;
        Ok(Self {
            codec,
            budget,
            state: Mutex::new(MemState::default()),
            counters: StoreCounters::default(),
        })
    }
    pub fn codec(&self) -> &BlockCodec {
        &self.codec
    }
    pub fn stats(&self) -> StoreStats {
        self.counters.snapshot()
    }
    fn lock(&self) -> Result<std::sync::MutexGuard<'_, MemState>> {
        self.state
            .lock()
            .map_err(|_| Error::new(libc::EIO, "dedup mem store poisoned"))
    }
    /// Canonical ids whose configured fingerprint and length match `plain`.
    /// A caller may reuse one only after proving byte equality against the
    /// resident plaintext; the fingerprint alone never decides identity.
    pub fn candidates(&self, plain: &[u8]) -> Result<Vec<String>> {
        let fingerprint = self.codec.config().fingerprint.digest(plain);
        let state = self.lock()?;
        Ok(state
            .buckets
            .get(&fingerprint)
            .map(|ids| {
                ids.iter()
                    .filter(|id| {
                        state
                            .entries
                            .get(*id)
                            .is_some_and(|entry| entry.plain_len == plain.len())
                    })
                    .cloned()
                    .collect()
            })
            .unwrap_or_default())
    }
    pub fn put(&self, plain: &[u8]) -> Result<MemPut> {
        if plain.is_empty() {
            return Err(Error::new(libc::EINVAL, "empty dedup block"));
        }
        let id = digest(plain);
        {
            let state = self.lock()?;
            if state.entries.contains_key(&id) {
                self.counters.puts.fetch_add(1, Ordering::Relaxed);
                self.counters.dedup_hits.fetch_add(1, Ordering::Relaxed);
                self.counters
                    .dedup_bytes
                    .fetch_add(plain.len() as u64, Ordering::Relaxed);
                return Ok(MemPut { id, inserted: false });
            }
        }
        let encoded = Arc::new(self.codec.encode(plain)?);
        let reservation = self.budget.reserve(encoded.capacity() as u64)?;
        let fingerprint = self.codec.config().fingerprint.digest(plain);
        let mut state = self.lock()?;
        // A concurrent insert may have won the race while we encoded.
        if let Some(entry) = state.entries.get(&id) {
            drop(reservation);
            let hit = entry.plain_len == plain.len();
            self.counters.puts.fetch_add(1, Ordering::Relaxed);
            if hit {
                self.counters.dedup_hits.fetch_add(1, Ordering::Relaxed);
                self.counters
                    .dedup_bytes
                    .fetch_add(plain.len() as u64, Ordering::Relaxed);
            }
            return Ok(MemPut {
                id,
                inserted: !hit,
            });
        }
        state.buckets.entry(fingerprint).or_default().push(id.clone());
        state.entries.insert(
            id.clone(),
            MemEntry {
                encoded,
                fingerprint,
                plain_len: plain.len(),
                _reservation: reservation,
            },
        );
        self.counters.puts.fetch_add(1, Ordering::Relaxed);
        self.counters
            .stored_bytes
            .fetch_add(self.entry_len(&state, &id), Ordering::Relaxed);
        self.counters
            .logical_bytes
            .fetch_add(plain.len() as u64, Ordering::Relaxed);
        Ok(MemPut { id, inserted: true })
    }
    fn entry_len(&self, state: &MemState, id: &str) -> u64 {
        state
            .entries
            .get(id)
            .map(|entry| entry.encoded.capacity() as u64)
            .unwrap_or(0)
    }
    pub fn get(&self, id: &str) -> Result<Option<Vec<u8>>> {
        let encoded = {
            let state = self.lock()?;
            match state.entries.get(id) {
                Some(entry) => entry.encoded.clone(),
                None => return Ok(None),
            }
        };
        let plain = self.codec.decode(&encoded)?;
        if digest(&plain) != id {
            return Err(Error::new(libc::EIO, "dedup block content mismatch"));
        }
        self.counters.gets.fetch_add(1, Ordering::Relaxed);
        self.counters
            .get_bytes
            .fetch_add(plain.len() as u64, Ordering::Relaxed);
        Ok(Some(plain))
    }
    pub fn contains(&self, id: &str) -> Result<bool> {
        Ok(self.lock()?.entries.contains_key(id))
    }
    /// Drop one resident block and release its budget.
    pub fn remove(&self, id: &str) -> Result<bool> {
        let mut state = self.lock()?;
        let Some(entry) = state.entries.remove(id) else {
            return Ok(false);
        };
        if let Some(ids) = state.buckets.get_mut(&entry.fingerprint) {
            ids.retain(|candidate| candidate != id);
            if ids.is_empty() {
                state.buckets.remove(&entry.fingerprint);
            }
        }
        Ok(true)
    }
    pub fn logical_bytes(&self) -> u64 {
        self.counters.logical_bytes.load(Ordering::Relaxed)
    }
    pub fn stored_bytes(&self) -> u64 {
        self.counters.stored_bytes.load(Ordering::Relaxed)
    }
}

/// Packs small records into 4 MiB blocks. Records keep their own identity in
/// the layer above; the packed block is what gets compressed and stored.
pub struct BlockBuilder {
    limit: usize,
    buffer: Vec<u8>,
}

impl BlockBuilder {
    pub fn new(limit: usize) -> Result<Self> {
        if limit < MIN_BLOCK_BYTES || limit > BLOCK_BYTES || limit % MIN_BLOCK_BYTES != 0 {
            return Err(Error::new(
                libc::EINVAL,
                "builder limit must be page aligned and <= 4 MiB",
            ));
        }
        Ok(Self {
            limit,
            buffer: Vec::new(),
        })
    }
    pub fn limit(&self) -> usize {
        self.limit
    }
    pub fn len(&self) -> usize {
        self.buffer.len()
    }
    pub fn is_empty(&self) -> bool {
        self.buffer.is_empty()
    }
    /// Append one record. Returns the previous block when the record does not
    /// fit; the record then starts the new block.
    pub fn push(&mut self, record: &[u8]) -> Result<Option<Vec<u8>>> {
        if record.len() > self.limit {
            return Err(Error::new(libc::EINVAL, "record exceeds block limit"));
        }
        if !self.buffer.is_empty() && self.buffer.len() + record.len() > self.limit {
            let full = std::mem::take(&mut self.buffer);
            self.buffer
                .try_reserve_exact(record.len())
                .map_err(|_| Error::new(libc::ENOMEM, "block builder allocation"))?;
            self.buffer.extend_from_slice(record);
            return Ok(Some(full));
        }
        self.buffer
            .try_reserve(record.len())
            .map_err(|_| Error::new(libc::ENOMEM, "block builder allocation"))?;
        self.buffer.extend_from_slice(record);
        Ok(None)
    }
    /// Take the current partial block, if any.
    pub fn take(&mut self) -> Option<Vec<u8>> {
        if self.buffer.is_empty() {
            None
        } else {
            Some(std::mem::take(&mut self.buffer))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::FileBackend;

    fn counter() -> u64 {
        static SERIAL: AtomicU64 = AtomicU64::new(0);
        SERIAL.fetch_add(1, Ordering::Relaxed)
    }
    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "dtfs-dedup-{}-{}-{}",
            std::process::id(),
            name,
            counter()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }
    fn noise(len: usize, seed: u64) -> Vec<u8> {
        let mut state = seed | 1;
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            out.push(state as u8);
        }
        out
    }
    fn text(len: usize, seed: u64) -> Vec<u8> {
        let words = [
            "dtfs ", "chunk ", "pack ", "build ", "cache ", "fuse ", "kernel ", "zstd ",
            "dedup ", "block ", "\n",
        ];
        let mut state = seed | 1;
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            out.extend_from_slice(words[(state as usize) % words.len()].as_bytes());
        }
        out.truncate(len);
        out
    }

    #[test]
    fn fingerprints_are_consistent_and_identity_stays_sha256() {
        let inputs = [b"".as_slice(), b"dtfs", &vec![7u8; 4096]];
        for input in inputs {
            assert_eq!(Fingerprint::Sha256.hex(input), digest(input));
            for engine in [Fingerprint::Sha256, Fingerprint::Blake3, Fingerprint::Xxh3] {
                assert_eq!(engine.hex(input).len(), 64);
                assert_eq!(engine.hex(input), engine.hex(input));
                assert_eq!(engine.digest(input), engine.digest(input));
            }
        }
        // Distinct engines and distinct inputs must not collide on this set.
        assert_ne!(
            Fingerprint::Blake3.digest(b"a"),
            Fingerprint::Blake3.digest(b"b")
        );
        assert_ne!(
            Fingerprint::Xxh3.digest(b"a"),
            Fingerprint::Xxh3.digest(b"b")
        );
        assert_ne!(
            Fingerprint::Sha256.digest(b"a"),
            Fingerprint::Blake3.digest(b"a")
        );
        assert_eq!(
            Fingerprint::Blake3.hex(b""),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );
        assert!(Fingerprint::Sha256.cryptographic());
        assert!(!Fingerprint::Xxh3.cryptographic());
    }

    #[test]
    fn config_validation_table() {
        let ok = Config::default();
        assert!(ok.validate().is_ok());
        assert!(Config::identity().validate().is_ok());
        let cases: Vec<(Config, i32)> = vec![
            (
                Config {
                    level: 0,
                    ..Config::default()
                },
                libc::EINVAL,
            ),
            (
                Config {
                    level: 23,
                    ..Config::default()
                },
                libc::EINVAL,
            ),
            (
                Config {
                    compression: Compression::None,
                    level: 3,
                    ..Config::default()
                },
                libc::EINVAL,
            ),
            (
                Config {
                    block_bytes: 1000,
                    ..Config::default()
                },
                libc::EINVAL,
            ),
            (
                Config {
                    block_bytes: BLOCK_BYTES * 2,
                    ..Config::default()
                },
                libc::EINVAL,
            ),
            (
                Config {
                    compression: Compression::Lz4,
                    level: 0,
                    dictionary_hex: Some("00".into()),
                    ..Config::default()
                },
                libc::EINVAL,
            ),
            (
                Config {
                    dictionary_file: Some("/x".into()),
                    dictionary_hex: Some("00".into()),
                    ..Config::default()
                },
                libc::EINVAL,
            ),
        ];
        for (config, code) in cases {
            assert_eq!(config.validate().unwrap_err().code, code);
        }
        // serde names are the config keys documented for deployment.
        let parsed: Config = serde_json::from_str(
            r#"{"fingerprint":"xxh3","compression":"lz4","level":0,"block_bytes":1048576}"#,
        )
        .unwrap();
        assert_eq!(parsed.fingerprint, Fingerprint::Xxh3);
        assert_eq!(parsed.compression, Compression::Lz4);
        parsed.validate().unwrap();
        assert!(serde_json::from_str::<Config>(r#"{"unknown":1}"#).is_err());
    }

    #[test]
    fn codec_roundtrips_every_engine_and_boundary() {
        let dict = train_dictionary(
            &(0..64)
                .map(|seed| text(2048, seed))
                .collect::<Vec<_>>(),
            4096,
        )
        .unwrap();
        let dict_hex = hex::encode(dict.as_bytes());
        let configs = vec![
            (Compression::None, 0, None),
            (Compression::Lz4, 0, None),
            (Compression::Zstd, 1, None),
            (Compression::Zstd, 3, None),
            (Compression::Zstd, 9, None),
            (Compression::Zstd, 3, Some(dict_hex.clone())),
        ];
        let inputs = vec![
            b"short".to_vec(),
            text(64 * 1024, 1),
            vec![0u8; BLOCK_BYTES],
            noise(BLOCK_BYTES, 42),
            {
                let mut mixed = text(BLOCK_BYTES / 2, 3);
                mixed.extend_from_slice(&noise(BLOCK_BYTES / 2, 4));
                mixed
            },
        ];
        for (compression, level, dictionary_hex) in configs {
            let config = Config {
                compression,
                level,
                dictionary_hex,
                ..Config::default()
            };
            let codec = BlockCodec::new(config).unwrap();
            for input in &inputs {
                let encoded = codec.encode(input).unwrap();
                assert_eq!(&codec.decode(&encoded).unwrap(), input);
                if compression == Compression::None {
                    assert_eq!(&encoded, input);
                } else if input.iter().all(|byte| *byte == 0) {
                    assert!(encoded.len() < input.len(), "{compression:?}");
                    assert!(is_encoded(&encoded));
                }
                // Incompressible input must not grow on disk.
                if input == &inputs[3] {
                    assert!(encoded.len() <= input.len());
                }
            }
        }
        // Raw bytes (legacy objects) decode transparently.
        let codec = BlockCodec::new(Config::default()).unwrap();
        assert_eq!(codec.decode(b"raw object").unwrap(), b"raw object");
    }

    #[test]
    fn dictionary_mismatch_fails_loudly() {
        let samples: Vec<Vec<u8>> = (0..64).map(|seed| text(2048, seed)).collect();
        let other: Vec<Vec<u8>> = (0..64).map(|seed| text(2048, 100 + seed)).collect();
        let dict_a = train_dictionary(&samples, 4096).unwrap();
        let dict_b = train_dictionary(&other, 4096).unwrap();
        assert_ne!(dict_a.id(), dict_b.id(), "test dictionaries must differ");
        let with_a = BlockCodec::new(Config {
            dictionary_hex: Some(hex::encode(dict_a.as_bytes())),
            ..Config::default()
        })
        .unwrap();
        let with_b = BlockCodec::new(Config {
            dictionary_hex: Some(hex::encode(dict_b.as_bytes())),
            ..Config::default()
        })
        .unwrap();
        let plain = text(64 * 1024, 9);
        let encoded = with_a.encode(&plain).unwrap();
        assert!(is_encoded(&encoded));
        assert_eq!(with_a.decode(&encoded).unwrap(), plain);
        assert!(with_b.decode(&encoded).is_err());
        let no_dict = BlockCodec::new(Config::default()).unwrap();
        assert!(no_dict.decode(&encoded).is_err());
        // Trailing garbage breaks the checksum, truncated headers fail parse.
        let mut corrupt = encoded.clone();
        let last = corrupt.len() - 1;
        corrupt[last] ^= 0xff;
        assert!(with_a.decode(&corrupt).is_err());
        assert!(with_a.decode(b"DTFSB1").is_err());
    }

    #[test]
    fn file_backend_store_is_single_copy_and_verifies() {
        let dir = scratch("store");
        let backend = FileBackend::new(dir.join("objects")).unwrap();
        let store = BlockStore::new(Config::default()).unwrap();
        let plain = text(1024 * 1024, 5);
        let first = store.put(&backend, &plain).unwrap();
        assert!(!first.dedup_skipped);
        assert_eq!(first.id, digest(&plain));
        assert!(first.encoded_len < plain.len());
        let second = store.put(&backend, &plain).unwrap();
        assert!(second.dedup_skipped);
        assert_eq!(second.id, first.id);
        let keys = backend.list_prefix(STORE_PREFIX).unwrap();
        assert_eq!(keys.len(), 1, "content must be stored once: {keys:?}");
        assert_eq!(store.get(&backend, &first.id).unwrap(), plain);
        // Tampered object is rejected by the envelope checksum.
        let key = &keys[0];
        let mut stored = backend.get(key, DECODE_BOUND).unwrap();
        let last = stored.len() - 1;
        stored[last] ^= 0x55;
        backend.put(key, &stored).unwrap();
        assert!(store.get(&backend, &first.id).is_err());
        // Unknown digest is a clean miss, malformed ids are refused.
        assert!(store.get(&backend, &"0".repeat(64)).is_err());
        assert_eq!(store.get(&backend, "xyz").unwrap_err().code, libc::EINVAL);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn memory_store_dedups_compresses_and_accounts() {
        let budget = Budget::new(8 << 20);
        let store = MemBlockStore::new(Config::default(), budget.clone()).unwrap();
        let block = text(BLOCK_BYTES, 11);
        let first = store.put(&block).unwrap();
        assert!(first.inserted);
        let second = store.put(&block).unwrap();
        assert!(!second.inserted);
        assert_eq!(store.stats().dedup_hits, 1);
        assert_eq!(store.stats().dedup_bytes, BLOCK_BYTES as u64);
        assert!(store.stored_bytes() < store.logical_bytes());
        assert_eq!(store.get(&first.id).unwrap().unwrap(), block);
        assert!(store.get(&digest(b"absent")).unwrap().is_none());
        assert!(store.contains(&first.id).unwrap());
        assert!(store.remove(&first.id).unwrap());
        assert!(!store.contains(&first.id).unwrap());
        assert_eq!(budget.used(), 0, "removal releases the reservation");
        // Admission is enforced by the shared budget.
        let small = MemBlockStore::new(Config::identity(), Budget::new(1024)).unwrap();
        assert_eq!(
            small.put(&text(4096, 1)).unwrap_err().code,
            libc::ENOMEM
        );
    }

    #[test]
    fn memory_store_candidates_follow_the_configured_fingerprint() {
        for engine in [Fingerprint::Sha256, Fingerprint::Blake3, Fingerprint::Xxh3] {
            let config = Config {
                fingerprint: engine,
                ..Config::identity()
            };
            let store = MemBlockStore::new(config, Budget::new(1 << 20)).unwrap();
            let block = text(4096, 21);
            let id = store.put(&block).unwrap().id;
            assert_eq!(store.candidates(&block).unwrap(), vec![id.clone()]);
            assert!(store.candidates(&text(4096, 22)).unwrap().is_empty());
        }
    }

    #[test]
    fn builder_packs_records_without_reordering() {
        let mut builder = BlockBuilder::new(8192).unwrap();
        let mut blocks = Vec::new();
        let mut expected = Vec::new();
        for index in 0..100u32 {
            let record = index.to_le_bytes().repeat(64); // 256 bytes
            expected.extend_from_slice(&record);
            if let Some(block) = builder.push(&record).unwrap() {
                blocks.push(block);
            }
        }
        if let Some(tail) = builder.take() {
            blocks.push(tail);
        }
        for block in &blocks {
            assert!(block.len() <= 8192 && !block.is_empty());
        }
        let packed: Vec<u8> = blocks.concat();
        assert_eq!(packed, expected);
        assert_eq!(blocks.len(), (100 * 256usize).div_ceil(8192));
        assert!(BlockBuilder::new(5000).is_err());
        let mut builder = BlockBuilder::new(4096).unwrap();
        assert_eq!(builder.push(&vec![0u8; 4097]).unwrap_err().code, libc::EINVAL);
    }
}
