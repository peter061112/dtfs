//! UC-031 A22 evaluation bench: dedup fingerprints, block codecs and the
//! 4 MiB packed-block store over a local file backend.
//!
//! Run one configuration/workload per process so CPU accounting is clean:
//!   cargo run --release -p dtfs-core --example dedup_eval -- \
//!     --workload build --fingerprint sha256 --compression zstd --level 3 \
//!     --files 40000 --generations 3 --dir /tmp/dtfs-eval
//!
//! Workloads: `hash` (fingerprint GB/s), `codec` (encode/decode MB/s and
//! ratio), `build` (CI-build-like duplicate small files), `rand4k` (4 KiB
//! random reads over compressed memory blocks), `seq` (sequential 4 MiB
//! large blocks over the file backend), `train` (zstd dictionary training).
//! Outputs one JSON line on stdout (`"result":true`), diagnostics on stderr.

use dtfs_core::{
    budget::Budget,
    dedup::{
        self, BlockBuilder, BlockCodec, BlockStore, Compression, Config, Fingerprint,
        MemBlockStore, BLOCK_BYTES,
    },
    storage::{digest, Backend, FileBackend},
};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    path::PathBuf,
    sync::Arc,
    time::Instant,
};

const MIB: f64 = 1024.0 * 1024.0;
const WORD: usize = 64;
const CORPUS_BYTES: usize = 256 * 1024;

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// Shared 64-byte word corpus: the reusable tables/headers/strings that real
/// build artefacts share across files. A zstd dictionary is trained on the
/// same corpus structure, so dictionary gains stay representative.
fn corpus() -> Vec<u8> {
    let mut rng = Rng::new(0x5EED_CAFE_F00D);
    let mut out = Vec::with_capacity(CORPUS_BYTES);
    while out.len() < CORPUS_BYTES {
        out.extend_from_slice(&rng.next().to_le_bytes());
    }
    out
}

fn push_noise_word(rng: &mut Rng, out: &mut Vec<u8>) {
    for _ in 0..WORD / 8 {
        out.extend_from_slice(&rng.next().to_le_bytes());
    }
}

/// Binary-like payload: 70% words from a small hot vocabulary (repeated
/// instruction/string patterns, dense locally so both lz4 and zstd find them),
/// 20% cold corpus words (tables), 10% entropy words (relocations, embedded
/// compressed data). The mix lands lz4/zstd ratios in the 2-4x range measured
/// for real build artefacts instead of the unrealistic 40x of pure templates.
fn payload(len: usize, seed: u64) -> Vec<u8> {
    let corpus = corpus();
    let words = CORPUS_BYTES / WORD;
    let mut rng = Rng::new(seed);
    let mut out = Vec::with_capacity(len + WORD);
    push_noise_word(&mut rng, &mut out); // unique per-file header word
    while out.len() < len {
        let roll = rng.below(100);
        if roll < 10 {
            push_noise_word(&mut rng, &mut out);
        } else {
            let index = if roll < 80 {
                rng.below(64)
            } else {
                64 + rng.below(words - 64)
            };
            out.extend_from_slice(&corpus[index * WORD..index * WORD + WORD]);
        }
    }
    out.truncate(len);
    out
}

fn noise(len: usize, seed: u64) -> Vec<u8> {
    let mut rng = Rng::new(seed);
    let mut out = Vec::with_capacity(len + WORD);
    while out.len() < len {
        push_noise_word(&mut rng, &mut out);
    }
    out.truncate(len);
    out
}

/// Build-artifact-like file with a unique header word; 95% of a rebuild
/// generation reuses generation 0 byte-for-byte (see `run_build`).
fn build_file(seed: u64, max: usize) -> Vec<u8> {
    let mut rng = Rng::new(seed);
    let size = 4096 + rng.below(max - 4096);
    payload(size, seed)
}

/// 4 MiB block with a per-block compressibility profile (70/30 like a build
/// tree tar: reusable artefacts plus already-compressed payloads).
fn seq_block(seed: u64) -> Vec<u8> {
    if seed % 10 < 7 {
        payload(BLOCK_BYTES, seed)
    } else {
        noise(BLOCK_BYTES, seed)
    }
}

fn cpu_seconds() -> f64 {
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) };
    if rc != 0 {
        return 0.0;
    }
    let tv = |t: libc::timeval| t.tv_sec as f64 + t.tv_usec as f64 / 1e6;
    tv(usage.ru_utime) + tv(usage.ru_stime)
}

struct Phase {
    wall_s: f64,
    cpu_s: f64,
}

struct PhaseTimer {
    started: Instant,
    cpu: f64,
}

impl PhaseTimer {
    fn start() -> Self {
        Self {
            started: Instant::now(),
            cpu: cpu_seconds(),
        }
    }
    fn stop(self) -> Phase {
        Phase {
            wall_s: self.started.elapsed().as_secs_f64(),
            cpu_s: cpu_seconds() - self.cpu,
        }
    }
}

fn phase_json(phase: &Phase, bytes: u64, nproc: usize) -> Value {
    let wall = phase.wall_s.max(1e-9);
    json!({
        "wall_s": phase.wall_s,
        "cpu_s": phase.cpu_s,
        "mb_s": bytes as f64 / MIB / wall,
        "cpu_pct_1core": phase.cpu_s / wall * 100.0,
        "cpu_share_machine_pct": phase.cpu_s / (wall * nproc as f64) * 100.0,
    })
}

struct Args {
    workload: String,
    fingerprint: Fingerprint,
    compression: Compression,
    level: i32,
    dict_file: Option<PathBuf>,
    dir: PathBuf,
    files: usize,
    generations: usize,
    blocks: usize,
    reads_cold: usize,
    reads_hot: usize,
    view_cache: usize,
    train_samples: usize,
    train_out: Option<PathBuf>,
    seed: u64,
}

impl Args {
    fn parse() -> Result<Self, String> {
        let mut args = Args {
            workload: "build".into(),
            fingerprint: Fingerprint::Sha256,
            compression: Compression::Zstd,
            level: 3,
            dict_file: None,
            dir: std::env::temp_dir().join("dtfs-dedup-eval"),
            files: 40_000,
            generations: 3,
            blocks: 1024,
            reads_cold: 4_000,
            reads_hot: 100_000,
            view_cache: 64,
            train_samples: 3_000,
            train_out: None,
            seed: 1,
        };
        let mut iter = std::env::args().skip(1);
        while let Some(flag) = iter.next() {
            let mut value = || iter.next().ok_or_else(|| format!("{flag} needs a value"));
            match flag.as_str() {
                "--workload" => args.workload = value()?,
                "--fingerprint" => {
                    args.fingerprint = match value()?.as_str() {
                        "sha256" => Fingerprint::Sha256,
                        "blake3" => Fingerprint::Blake3,
                        "xxh3" => Fingerprint::Xxh3,
                        other => return Err(format!("unknown fingerprint {other}")),
                    }
                }
                "--compression" => {
                    args.compression = match value()?.as_str() {
                        "none" => Compression::None,
                        "lz4" => Compression::Lz4,
                        "zstd" => Compression::Zstd,
                        other => return Err(format!("unknown compression {other}")),
                    }
                }
                "--level" => {
                    args.level = value()?
                        .parse()
                        .map_err(|_| "--level must be an integer".to_string())?
                }
                "--dict-file" => args.dict_file = Some(PathBuf::from(value()?)),
                "--dir" => args.dir = PathBuf::from(value()?),
                "--files" => args.files = parse_usize(&value()?, "--files")?,
                "--generations" => args.generations = parse_usize(&value()?, "--generations")?,
                "--blocks" => args.blocks = parse_usize(&value()?, "--blocks")?,
                "--reads-cold" => args.reads_cold = parse_usize(&value()?, "--reads-cold")?,
                "--reads-hot" => args.reads_hot = parse_usize(&value()?, "--reads-hot")?,
                "--view-cache" => args.view_cache = parse_usize(&value()?, "--view-cache")?,
                "--train-samples" => {
                    args.train_samples = parse_usize(&value()?, "--train-samples")?
                }
                "--train-out" => args.train_out = Some(PathBuf::from(value()?)),
                "--seed" => args.seed = value()?.parse().map_err(|_| "--seed".to_string())?,
                "-h" | "--help" => return Err("help".into()),
                other => return Err(format!("unknown flag {other}")),
            }
        }
        Ok(args)
    }
    fn config(&self) -> Config {
        let level = if self.compression == Compression::Zstd {
            self.level
        } else {
            0
        };
        Config {
            fingerprint: self.fingerprint,
            compression: self.compression,
            level,
            dictionary_file: self.dict_file.clone(),
            dictionary_hex: None,
            block_bytes: BLOCK_BYTES,
        }
    }
}

fn parse_usize(raw: &str, flag: &str) -> Result<usize, String> {
    raw.parse().map_err(|_| format!("{flag} must be a number"))
}

fn main() {
    let args = match Args::parse() {
        Ok(args) => args,
        Err(error) => {
            eprintln!("dedup_eval: {error}");
            eprintln!(
                "usage: dedup_eval --workload build|rand4k|seq|hash|codec|train \
                 --fingerprint sha256|blake3|xxh3 --compression none|lz4|zstd --level N \
                 --dict-file PATH --dir DIR --files N --generations N --blocks N \
                 --reads-cold N --reads-hot N --view-cache N --train-samples N --train-out PATH"
            );
            std::process::exit(2);
        }
    };
    if let Err(error) = args.config().validate() {
        eprintln!("dedup_eval: invalid config: {error}");
        std::process::exit(2);
    }
    let nproc = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    if let Err(error) = std::fs::create_dir_all(&args.dir) {
        eprintln!("dedup_eval: scratch dir: {error}");
        std::process::exit(2);
    }
    let result = match args.workload.as_str() {
        "hash" => run_hash(&args, nproc),
        "codec" => run_codec(&args, nproc),
        "build" => run_build(&args, nproc),
        "rand4k" => run_rand4k(&args, nproc),
        "seq" => run_seq(&args, nproc),
        "train" => run_train(&args),
        other => Err(format!("unknown workload {other}")),
    };
    match result {
        Ok(mut value) => {
            value["result"] = json!(true);
            value["nproc"] = json!(nproc);
            println!("{value}");
        }
        Err(error) => {
            eprintln!("dedup_eval: {error}");
            std::process::exit(1);
        }
    }
}

fn common(args: &Args) -> Value {
    json!({
        "workload": args.workload,
        "fingerprint": args.fingerprint.name(),
        "compression": args.compression.name(),
        "level": if args.compression == Compression::Zstd { args.level } else { 0 },
        "dictionary": args.dict_file.is_some(),
        "seed": args.seed,
    })
}

fn run_hash(args: &Args, nproc: usize) -> Result<Value, String> {
    let blocks = 256usize; // 1 GiB of 4 MiB blocks
    let input: Vec<Vec<u8>> = (0..blocks)
        .map(|index| {
            let seed = args.seed.wrapping_add(index as u64);
            if index % 2 == 0 {
                payload(BLOCK_BYTES, seed)
            } else {
                noise(BLOCK_BYTES, seed)
            }
        })
        .collect();
    let bytes = (blocks * BLOCK_BYTES) as u64;
    let timer = PhaseTimer::start();
    let mut sink = 0u64;
    for block in &input {
        let digest = args.fingerprint.digest(block);
        sink ^= u64::from_le_bytes(digest[..8].try_into().expect("digest prefix"));
    }
    let phase = timer.stop();
    let mut value = common(args);
    value["bytes"] = json!(bytes);
    value["hash"] = phase_json(&phase, bytes, nproc);
    value["sink"] = json!(sink);
    Ok(value)
}

fn run_codec(args: &Args, nproc: usize) -> Result<Value, String> {
    let codec = BlockCodec::new(args.config()).map_err(|e| e.to_string())?;
    let blocks: Vec<Vec<u8>> = (0..64)
        .map(|index| {
            let seed = args.seed.wrapping_add(index as u64);
            if index % 4 != 3 {
                payload(BLOCK_BYTES, seed)
            } else {
                noise(BLOCK_BYTES, seed)
            }
        })
        .collect();
    let plain_bytes = (blocks.len() * BLOCK_BYTES) as u64;
    let encode_timer = PhaseTimer::start();
    let mut encoded = Vec::with_capacity(blocks.len());
    for block in &blocks {
        encoded.push(codec.encode(block).map_err(|e| e.to_string())?);
    }
    let encode = encode_timer.stop();
    let encoded_bytes: u64 = encoded.iter().map(|block| block.len() as u64).sum();
    let decode_timer = PhaseTimer::start();
    let mut sink = 0u64;
    for (index, body) in encoded.iter().enumerate() {
        let plain = codec.decode(body).map_err(|e| e.to_string())?;
        if plain != blocks[index] {
            return Err("codec roundtrip mismatch".into());
        }
        sink ^= plain[0] as u64;
    }
    let decode = decode_timer.stop();
    let mut value = common(args);
    value["plain_bytes"] = json!(plain_bytes);
    value["encoded_bytes"] = json!(encoded_bytes);
    value["ratio"] = json!(plain_bytes as f64 / encoded_bytes.max(1) as f64);
    value["encode"] = phase_json(&encode, plain_bytes, nproc);
    value["decode"] = phase_json(&decode, plain_bytes, nproc);
    value["sink"] = json!(sink);
    Ok(value)
}

struct PackRecord {
    id: String,
    chunks: Vec<(String, u32, u32)>,
}

fn flush_pack(
    block: Vec<u8>,
    pending: &mut Vec<(String, u32, u32)>,
    packs: &mut Vec<PackRecord>,
    store: &BlockStore,
    backend: &FileBackend,
) -> Result<(), String> {
    let stored = store.put(backend, &block).map_err(|e| e.to_string())?;
    packs.push(PackRecord {
        id: stored.id,
        chunks: std::mem::take(pending),
    });
    Ok(())
}

fn push_chunk(
    builder: &mut BlockBuilder,
    pending: &mut Vec<(String, u32, u32)>,
    chunk: &[u8],
    id: &str,
    packs: &mut Vec<PackRecord>,
    store: &BlockStore,
    backend: &FileBackend,
) -> Result<(), String> {
    let offset = builder.len() as u32;
    let len = chunk.len() as u32;
    match builder.push(chunk).map_err(|e| e.to_string())? {
        Some(block) => {
            // The returned block is the previous one; `pending` lists its
            // chunks. The current chunk starts the next block at offset 0.
            flush_pack(block, pending, packs, store, backend)?;
            pending.push((id.to_string(), 0, len));
        }
        None => pending.push((id.to_string(), offset, len)),
    }
    Ok(())
}

fn run_build(args: &Args, nproc: usize) -> Result<Value, String> {
    let store = BlockStore::new(args.config()).map_err(|e| e.to_string())?;
    let backend = FileBackend::new(args.dir.join("objects")).map_err(|e| e.to_string())?;
    let mem = MemBlockStore::new(args.config(), Budget::new(8 << 30)).map_err(|e| e.to_string())?;
    let mut builder = BlockBuilder::new(BLOCK_BYTES).map_err(|e| e.to_string())?;
    let mut packs: Vec<PackRecord> = Vec::new();
    let mut pending: Vec<(String, u32, u32)> = Vec::new();
    let mut by_id: HashSet<String> = HashSet::new();
    let mut by_fp: HashMap<[u8; 32], Vec<(String, usize, Arc<Vec<u8>>)>> = HashMap::new();
    let mut file_ids: Vec<Vec<String>> = Vec::with_capacity(args.generations);
    let mut logical_bytes = 0u64;
    let mut unique_bytes = 0u64;
    let mut dedup_hits = 0u64;
    let mut value = common(args);

    let write_timer = PhaseTimer::start();
    for generation in 0..args.generations {
        let mut ids = Vec::with_capacity(args.files);
        for index in 0..args.files {
            // 95% of a generation repeats generation 0 byte-for-byte.
            let reuse = generation > 0 && index * 100 / args.files < 95;
            let seed = if reuse || generation == 0 {
                args.seed.wrapping_add(index as u64)
            } else {
                args.seed
                    .wrapping_add(0x1000_0000)
                    .wrapping_add((generation * args.files + index) as u64)
            };
            let file = build_file(seed, 256 * 1024);
            logical_bytes += file.len() as u64;
            ids.push(digest(&file));
            mem.put(&file).map_err(|e| e.to_string())?;
            // Chunk into <=1 MiB pieces; today's build files are mostly one chunk.
            for chunk in file.chunks(dtfs_core::model::CHUNK) {
                if args.fingerprint == Fingerprint::Sha256 {
                    let id = digest(chunk);
                    if by_id.insert(id.clone()) {
                        unique_bytes += chunk.len() as u64;
                        push_chunk(
                            &mut builder, &mut pending, chunk, &id, &mut packs, &store, &backend,
                        )?;
                    } else {
                        dedup_hits += 1;
                    }
                } else {
                    let fp = args.fingerprint.digest(chunk);
                    let mut hit = None;
                    if let Some(candidates) = by_fp.get(&fp) {
                        for (candidate_id, candidate_len, candidate) in candidates {
                            if *candidate_len == chunk.len() && candidate.as_slice() == chunk {
                                hit = Some(candidate_id.clone());
                                break;
                            }
                        }
                    }
                    match hit {
                        Some(_) => dedup_hits += 1,
                        None => {
                            let id = digest(chunk);
                            if by_id.insert(id.clone()) {
                                unique_bytes += chunk.len() as u64;
                                by_fp.entry(fp).or_default().push((
                                    id.clone(),
                                    chunk.len(),
                                    Arc::new(chunk.to_vec()),
                                ));
                                push_chunk(
                                    &mut builder, &mut pending, chunk, &id, &mut packs, &store,
                                    &backend,
                                )?;
                            } else {
                                dedup_hits += 1;
                            }
                        }
                    }
                }
            }
        }
        file_ids.push(ids);
    }
    if let Some(block) = builder.take() {
        flush_pack(block, &mut pending, &mut packs, &store, &backend)?;
    }
    let write = write_timer.stop();
    let stored_bytes: u64 = packs
        .iter()
        .map(|pack| {
            backend
                .get(
                    &format!("{}/{}", dedup::STORE_PREFIX, pack.id),
                    BLOCK_BYTES + 4096,
                )
                .map(|bytes| bytes.len() as u64)
                .unwrap_or(0)
        })
        .sum();
    // Read phase 1: memory-resident compressed files (all generations).
    let mem_read_timer = PhaseTimer::start();
    let mut mem_bytes = 0u64;
    for ids in &file_ids {
        for id in ids {
            let block = mem
                .get(id)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("missing mem block {id}"))?;
            mem_bytes += block.len() as u64;
        }
    }
    let mem_read = mem_read_timer.stop();
    // Read phase 2: storage packs decoded once each, every chunk verified.
    let store_read_timer = PhaseTimer::start();
    let mut verified = 0u64;
    let mut verified_bytes = 0u64;
    for pack in &packs {
        let plain = store
            .get(&backend, &pack.id)
            .map_err(|e| format!("pack {}: {e}", pack.id))?;
        for (chunk_id, offset, len) in &pack.chunks {
            let slice = &plain[*offset as usize..(*offset + *len) as usize];
            if digest(slice) != *chunk_id {
                return Err(format!("chunk {chunk_id} verification failed"));
            }
            verified += 1;
            verified_bytes += *len as u64;
        }
    }
    let store_read = store_read_timer.stop();

    value["logical_bytes"] = json!(logical_bytes);
    value["unique_chunk_bytes"] = json!(unique_bytes);
    value["dedup_hits"] = json!(dedup_hits);
    value["packs"] = json!(packs.len());
    value["stored_bytes"] = json!(stored_bytes);
    value["storage_ratio"] = json!(logical_bytes as f64 / stored_bytes.max(1) as f64);
    value["mem_logical_bytes"] = json!(mem.logical_bytes());
    value["mem_stored_bytes"] = json!(mem.stored_bytes());
    value["mem_ratio"] = json!(mem.logical_bytes() as f64 / mem.stored_bytes().max(1) as f64);
    value["write"] = phase_json(&write, logical_bytes, nproc);
    value["mem_read"] = phase_json(&mem_read, mem_bytes, nproc);
    value["store_read"] = phase_json(&store_read, verified_bytes, nproc);
    value["verified_chunks"] = json!(verified);
    Ok(value)
}

fn run_rand4k(args: &Args, nproc: usize) -> Result<Value, String> {
    let mem = MemBlockStore::new(args.config(), Budget::new(4 << 30)).map_err(|e| e.to_string())?;
    let blocks = args.blocks.max(1);
    let mut ids = Vec::with_capacity(blocks);
    for index in 0..blocks {
        let seed = args.seed.wrapping_add(index as u64);
        let block = if index % 5 != 4 {
            payload(BLOCK_BYTES, seed)
        } else {
            noise(BLOCK_BYTES, seed)
        };
        ids.push(mem.put(&block).map_err(|e| e.to_string())?.id);
    }
    let mut value = common(args);
    // Cold: no decoded view survives between reads of different blocks.
    let cold_timer = PhaseTimer::start();
    let mut rng = Rng::new(args.seed ^ 0xC01D);
    let mut sink = 0u64;
    for _ in 0..args.reads_cold {
        let ordinal = rng.below(ids.len());
        let offset = rng.below(BLOCK_BYTES - 4096);
        let block = mem
            .get(&ids[ordinal])
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "missing rand4k block".to_string())?;
        sink = sink.wrapping_add(block[offset] as u64);
    }
    let cold = cold_timer.stop();
    // Hot: a decoded-view LRU holds the working set; reads slice 4 KiB.
    let mut cache: BTreeMap<usize, Arc<Vec<u8>>> = BTreeMap::new();
    let working_set = blocks.min(args.view_cache.max(1));
    let hot_timer = PhaseTimer::start();
    for _ in 0..args.reads_hot {
        let ordinal = rng.below(working_set);
        let offset = rng.below(BLOCK_BYTES - 4096);
        if !cache.contains_key(&ordinal) {
            if cache.len() >= args.view_cache.max(1) {
                if let Some(victim) = cache.keys().next().copied() {
                    cache.remove(&victim);
                }
            }
            let block = mem
                .get(&ids[ordinal])
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "missing rand4k block".to_string())?;
            cache.insert(ordinal, Arc::new(block));
        }
        sink = sink.wrapping_add(cache[&ordinal][offset] as u64);
    }
    let hot = hot_timer.stop();

    value["blocks"] = json!(blocks);
    value["dataset_bytes"] = json!((blocks * BLOCK_BYTES) as u64);
    value["mem_logical_bytes"] = json!(mem.logical_bytes());
    value["mem_stored_bytes"] = json!(mem.stored_bytes());
    value["mem_ratio"] = json!(mem.logical_bytes() as f64 / mem.stored_bytes().max(1) as f64);
    value["reads_cold"] = json!(args.reads_cold);
    value["cold"] = phase_json(&cold, (args.reads_cold * 4096) as u64, nproc);
    value["cold_iops"] = json!(args.reads_cold as f64 / cold.wall_s.max(1e-9));
    value["reads_hot"] = json!(args.reads_hot);
    value["hot"] = phase_json(&hot, (args.reads_hot * 4096) as u64, nproc);
    value["hot_iops"] = json!(args.reads_hot as f64 / hot.wall_s.max(1e-9));
    value["sink"] = json!(sink);
    Ok(value)
}

fn run_seq(args: &Args, nproc: usize) -> Result<Value, String> {
    let store = BlockStore::new(args.config()).map_err(|e| e.to_string())?;
    let backend = FileBackend::new(args.dir.join("objects")).map_err(|e| e.to_string())?;
    let blocks = args.blocks.max(1);
    let write_timer = PhaseTimer::start();
    let mut ids = Vec::with_capacity(blocks);
    let mut stored_bytes = 0u64;
    let mut input = Vec::with_capacity(blocks);
    for index in 0..blocks {
        let block = seq_block(args.seed.wrapping_add(index as u64));
        input.push(Arc::new(block));
        let stored = store
            .put(&backend, &input[index])
            .map_err(|e| e.to_string())?;
        stored_bytes += stored.encoded_len as u64;
        ids.push(stored.id);
    }
    let write = write_timer.stop();
    let read_timer = PhaseTimer::start();
    let mut sink = 0u64;
    for (index, id) in ids.iter().enumerate() {
        let plain = store.get(&backend, id).map_err(|e| e.to_string())?;
        if plain != *input[index] {
            return Err(format!("seq block {id} roundtrip mismatch"));
        }
        sink = sink.wrapping_add(plain[0] as u64);
    }
    let read = read_timer.stop();
    let logical = (blocks * BLOCK_BYTES) as u64;
    let mut value = common(args);
    value["blocks"] = json!(blocks);
    value["logical_bytes"] = json!(logical);
    value["stored_bytes"] = json!(stored_bytes);
    value["storage_ratio"] = json!(logical as f64 / stored_bytes.max(1) as f64);
    value["write"] = phase_json(&write, logical, nproc);
    value["read"] = phase_json(&read, logical, nproc);
    value["sink"] = json!(sink);
    Ok(value)
}

fn run_train(args: &Args) -> Result<Value, String> {
    let out = args
        .train_out
        .clone()
        .ok_or_else(|| "train needs --train-out".to_string())?;
    let samples: Vec<Vec<u8>> = (0..args.train_samples)
        .map(|index| build_file(args.seed.wrapping_add(index as u64), 64 * 1024))
        .collect();
    let timer = PhaseTimer::start();
    let dictionary = dedup::train_dictionary(&samples, 110 * 1024).map_err(|e| e.to_string())?;
    let phase = timer.stop();
    std::fs::write(&out, dictionary.as_bytes()).map_err(|e| e.to_string())?;
    let mut value = common(args);
    value["samples"] = json!(samples.len());
    value["dictionary_bytes"] = json!(dictionary.len());
    value["dictionary_id"] = json!(dictionary.id());
    value["dictionary_file"] = json!(out.display().to_string());
    value["train"] = json!({"wall_s": phase.wall_s, "cpu_s": phase.cpu_s});
    Ok(value)
}
