//! Pure-Rust streaming checksums (MD5, SHA-1, HMAC-SHA1, SHA-256, CRC32 IEEE,
//! CRC32C Castagnoli, CRC64-NVME, CRC64-ECMA-182), single-pass `MultiHasher`,
//! and S3/multi-cloud multipart checksum combiners.

use crate::error::S3Error;
use base64::{engine::general_purpose::STANDARD, Engine};
use md5::Md5;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

// ============================================================================
// Pure-Rust Streaming SHA-1 (FIPS 180-4)
// ============================================================================

/// Pure-Rust streaming SHA-1 (FIPS 180-4) implementation with zero external crates.
#[derive(Debug, Clone)]
pub struct Sha1 {
    state: [u32; 5],
    block: [u8; 64],
    block_len: usize,
    total_len: u64,
}

impl Default for Sha1 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha1 {
    pub fn new() -> Self {
        Self {
            state: [
                0x6745_2301,
                0xEFCD_AB89,
                0x98BA_DCFE,
                0x1032_5476,
                0xC3D2_E1F0,
            ],
            block: [0u8; 64],
            block_len: 0,
            total_len: 0,
        }
    }

    pub fn digest(data: &[u8]) -> [u8; 20] {
        let mut h = Self::new();
        h.update(data);
        h.finalize()
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);

        if self.block_len > 0 {
            let need = 64 - self.block_len;
            if data.len() < need {
                self.block[self.block_len..self.block_len + data.len()].copy_from_slice(data);
                self.block_len += data.len();
                return;
            }
            self.block[self.block_len..64].copy_from_slice(&data[..need]);
            let blk = self.block;
            self.compress(&blk);
            self.block_len = 0;
            data = &data[need..];
        }

        while data.len() >= 64 {
            let mut blk = [0u8; 64];
            blk.copy_from_slice(&data[..64]);
            self.compress(&blk);
            data = &data[64..];
        }

        if !data.is_empty() {
            self.block[..data.len()].copy_from_slice(data);
            self.block_len = data.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 20] {
        let bit_len = self.total_len.wrapping_mul(8);

        self.block[self.block_len] = 0x80;
        self.block_len += 1;

        if self.block_len > 56 {
            for b in &mut self.block[self.block_len..64] {
                *b = 0;
            }
            let blk = self.block;
            self.compress(&blk);
            self.block_len = 0;
        }

        for b in &mut self.block[self.block_len..56] {
            *b = 0;
        }
        self.block[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let blk = self.block;
        self.compress(&blk);

        let mut out = [0u8; 20];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 80];
        for (i, slot) in w.iter_mut().take(16).enumerate() {
            *slot = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let [mut a, mut b, mut c, mut d, mut e] = self.state;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC_u32),
                _ => (b ^ c ^ d, 0xCA62_C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
    }
}

/// Pure-Rust RFC 2104 HMAC-SHA1 built on [`Sha1`] with zero external crates.
///
/// Used to verify AWS SigV2, Alibaba Cloud OSS V1, and Tencent Cloud COS
/// (`q-sign-algorithm=sha1`) request signatures.
pub fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; 20] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = Sha1::digest(key);
        key_block[..20].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha1::new();
    inner.update(&ipad);
    inner.update(data);
    let inner_digest = inner.finalize();

    let mut outer = Sha1::new();
    outer.update(&opad);
    outer.update(&inner_digest);
    outer.finalize()
}

// ============================================================================
// Pure-Rust Streaming CRC32 (IEEE 802.3) & CRC32C (Castagnoli) — Slicing-by-4
// ============================================================================

const CRC32_POLY: u32 = 0xEDB8_8320;
const CRC32C_POLY: u32 = 0x82F6_3B78;

const fn make_crc32_slice4_tables(poly: u32) -> [[u32; 256]; 4] {
    let mut t = [[0u32; 256]; 4];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if (c & 1) != 0 {
                c = (c >> 1) ^ poly;
            } else {
                c >>= 1;
            }
            bit += 1;
        }
        t[0][i] = c;
        i += 1;
    }
    let mut k = 1usize;
    while k < 4 {
        let mut j = 0usize;
        while j < 256 {
            let prev = t[k - 1][j];
            t[k][j] = (prev >> 8) ^ t[0][(prev & 0xff) as usize];
            j += 1;
        }
        k += 1;
    }
    t
}

static CRC32_TABLES: [[u32; 256]; 4] = make_crc32_slice4_tables(CRC32_POLY);
static CRC32C_TABLES: [[u32; 256]; 4] = make_crc32_slice4_tables(CRC32C_POLY);

#[inline]
fn crc32_update_slice4(mut crc: u32, data: &[u8], tables: &[[u32; 256]; 4]) -> u32 {
    let mut chunks = data.chunks_exact(4);
    for chunk in &mut chunks {
        crc ^= u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        crc = tables[3][(crc & 0xff) as usize]
            ^ tables[2][((crc >> 8) & 0xff) as usize]
            ^ tables[1][((crc >> 16) & 0xff) as usize]
            ^ tables[0][(crc >> 24) as usize];
    }
    for &b in chunks.remainder() {
        crc = (crc >> 8) ^ tables[0][((crc ^ b as u32) & 0xff) as usize];
    }
    crc
}

/// Pure-Rust streaming CRC-32 (IEEE 802.3, polynomial `0xEDB88320`) using slicing-by-4.
#[derive(Debug, Clone)]
pub struct Crc32 {
    state: u32,
}

impl Default for Crc32 {
    fn default() -> Self {
        Self::new()
    }
}

impl Crc32 {
    pub fn new() -> Self {
        Self { state: 0xFFFF_FFFF }
    }

    pub fn digest(data: &[u8]) -> u32 {
        let mut h = Self::new();
        h.update(data);
        h.finalize()
    }

    pub fn update(&mut self, data: &[u8]) {
        self.state = crc32_update_slice4(self.state, data, &CRC32_TABLES);
    }

    pub fn value(&self) -> u32 {
        !self.state
    }

    pub fn finalize(self) -> u32 {
        !self.state
    }
}

/// Pure-Rust streaming CRC-32C (Castagnoli, polynomial `0x82F63B78`) using slicing-by-4.
#[derive(Debug, Clone)]
pub struct Crc32c {
    state: u32,
}

impl Default for Crc32c {
    fn default() -> Self {
        Self::new()
    }
}

impl Crc32c {
    pub fn new() -> Self {
        Self { state: 0xFFFF_FFFF }
    }

    pub fn digest(data: &[u8]) -> u32 {
        let mut h = Self::new();
        h.update(data);
        h.finalize()
    }

    pub fn update(&mut self, data: &[u8]) {
        self.state = crc32_update_slice4(self.state, data, &CRC32C_TABLES);
    }

    pub fn value(&self) -> u32 {
        !self.state
    }

    pub fn finalize(self) -> u32 {
        !self.state
    }
}

// ============================================================================
// Pure-Rust Streaming CRC-64/NVME & CRC-64/ECMA-182 (Slicing-by-4)
// ============================================================================

const CRC64_NVME_POLY: u64 = 0x9A6C_9329_AC4B_C9B5;
/// Reflected ECMA-182 polynomial (Go `hash/crc64.ECMA`, Alibaba OSS / Tencent COS / Baidu BOS).
const CRC64_ECMA_POLY: u64 = 0xC96C_5795_D787_0F42;

const fn make_crc64_table(poly: u64) -> [u64; 256] {
    let mut table = [0u64; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u64;
        let mut bit = 0;
        while bit < 8 {
            if (c & 1) != 0 {
                c = (c >> 1) ^ poly;
            } else {
                c >>= 1;
            }
            bit += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

const fn make_crc64_slice4_tables(poly: u64) -> [[u64; 256]; 4] {
    let mut t = [[0u64; 256]; 4];
    t[0] = make_crc64_table(poly);
    let mut k = 1usize;
    while k < 4 {
        let mut j = 0usize;
        while j < 256 {
            let prev = t[k - 1][j];
            t[k][j] = (prev >> 8) ^ t[0][(prev & 0xff) as usize];
            j += 1;
        }
        k += 1;
    }
    t
}

static CRC64_NVME_TABLE: [u64; 256] = make_crc64_table(CRC64_NVME_POLY);
static CRC64_ECMA_TABLES: [[u64; 256]; 4] = make_crc64_slice4_tables(CRC64_ECMA_POLY);

#[inline]
fn crc64_update_slice4(mut crc: u64, data: &[u8], tables: &[[u64; 256]; 4]) -> u64 {
    let mut chunks = data.chunks_exact(4);
    for chunk in &mut chunks {
        let x = (crc as u32) ^ u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        crc = (crc >> 32)
            ^ tables[3][(x & 0xff) as usize]
            ^ tables[2][((x >> 8) & 0xff) as usize]
            ^ tables[1][((x >> 16) & 0xff) as usize]
            ^ tables[0][(x >> 24) as usize];
    }
    for &b in chunks.remainder() {
        crc = (crc >> 8) ^ tables[0][((crc ^ b as u64) & 0xff) as usize];
    }
    crc
}

/// Pure-Rust streaming CRC-64/NVME (reflected polynomial `0x9A6C9329AC4BC9B5`),
/// required for modern `boto3 1.44+` default streaming checksum trailers.
#[derive(Debug, Clone)]
pub struct Crc64Nvme {
    state: u64,
}

impl Default for Crc64Nvme {
    fn default() -> Self {
        Self::new()
    }
}

impl Crc64Nvme {
    pub fn new() -> Self {
        Self {
            state: 0xFFFF_FFFF_FFFF_FFFF,
        }
    }

    pub fn digest(data: &[u8]) -> u64 {
        let mut h = Self::new();
        h.update(data);
        h.finalize()
    }

    pub fn update(&mut self, data: &[u8]) {
        let mut crc = self.state;
        for &b in data {
            crc = (crc >> 8) ^ CRC64_NVME_TABLE[((crc ^ b as u64) & 0xff) as usize];
        }
        self.state = crc;
    }

    pub fn value(&self) -> u64 {
        !self.state
    }

    pub fn finalize(self) -> u64 {
        !self.state
    }
}

/// Pure-Rust streaming CRC-64/ECMA-182 (reflected polynomial `0xC96C5795D7870F42`,
/// `init = 0xFFFFFFFFFFFFFFFF`, `xorout = 0xFFFFFFFFFFFFFFFF`) using slicing-by-4.
///
/// Matches Alibaba Cloud OSS (`x-oss-hash-crc64ecma`), Tencent Cloud COS
/// (`x-cos-hash-crc64ecma`), Baidu Cloud BOS (`x-bce-content-crc64ecma`),
/// Python `crcmod.mkCrcFun(0x142F0E1EBA9EA3693, initCrc=0, xorOut=0xFFFFFFFFFFFFFFFF, rev=True)`,
/// and Go `hash/crc64.MakeTable(crc64.ECMA)`.
#[derive(Debug, Clone)]
pub struct Crc64EcmaHasher {
    state: u64,
}

impl Default for Crc64EcmaHasher {
    fn default() -> Self {
        Self::new()
    }
}

impl Crc64EcmaHasher {
    pub fn new() -> Self {
        Self {
            state: 0xFFFF_FFFF_FFFF_FFFF,
        }
    }

    pub fn digest(data: &[u8]) -> u64 {
        let mut h = Self::new();
        h.update(data);
        h.finalize()
    }

    pub fn update(&mut self, data: &[u8]) {
        self.state = crc64_update_slice4(self.state, data, &CRC64_ECMA_TABLES);
    }

    pub fn value(&self) -> u64 {
        !self.state
    }

    pub fn finalize(self) -> u64 {
        !self.state
    }
}

/// Computes the CRC-64/ECMA-182 digest of `data` in a single pass.
pub fn crc64_ecma(data: &[u8]) -> u64 {
    Crc64EcmaHasher::digest(data)
}

// ============================================================================
// GF(2) CRC Combine Functions (for Full-Object Multipart Checksums)
// ============================================================================

fn gf2_matrix_times_u32(mat: &[u32; 32], mut vec: u32) -> u32 {
    let mut sum = 0u32;
    let mut idx = 0usize;
    while vec != 0 {
        if (vec & 1) != 0 {
            sum ^= mat[idx];
        }
        vec >>= 1;
        idx += 1;
    }
    sum
}

fn gf2_matrix_square_u32(square: &mut [u32; 32], mat: &[u32; 32]) {
    for n in 0..32 {
        square[n] = gf2_matrix_times_u32(mat, mat[n]);
    }
}

fn crc32_combine_poly(mut crc1: u32, crc2: u32, mut len2: u64, poly: u32) -> u32 {
    if len2 == 0 {
        return crc1;
    }
    let mut odd = [0u32; 32];
    let mut even = [0u32; 32];
    odd[0] = poly;
    let mut row = 1u32;
    for slot in odd.iter_mut().skip(1) {
        *slot = row;
        row <<= 1;
    }
    gf2_matrix_square_u32(&mut even, &odd);
    gf2_matrix_square_u32(&mut odd, &even);

    loop {
        gf2_matrix_square_u32(&mut even, &odd);
        if (len2 & 1) != 0 {
            crc1 = gf2_matrix_times_u32(&even, crc1);
        }
        len2 >>= 1;
        if len2 == 0 {
            break;
        }
        gf2_matrix_square_u32(&mut odd, &even);
        if (len2 & 1) != 0 {
            crc1 = gf2_matrix_times_u32(&odd, crc1);
        }
        len2 >>= 1;
        if len2 == 0 {
            break;
        }
    }
    crc1 ^ crc2
}

/// Combines two CRC-32 (IEEE) digests such that `crc32_combine(crc(A), crc(B), B.len()) == crc(A || B)`.
pub fn crc32_combine(crc1: u32, crc2: u32, len2: u64) -> u32 {
    crc32_combine_poly(crc1, crc2, len2, CRC32_POLY)
}

/// Combines two CRC-32C (Castagnoli) digests such that `crc32c_combine(crc(A), crc(B), B.len()) == crc(A || B)`.
pub fn crc32c_combine(crc1: u32, crc2: u32, len2: u64) -> u32 {
    crc32_combine_poly(crc1, crc2, len2, CRC32C_POLY)
}

fn gf2_matrix_times_u64(mat: &[u64; 64], mut vec: u64) -> u64 {
    let mut sum = 0u64;
    let mut idx = 0usize;
    while vec != 0 {
        if (vec & 1) != 0 {
            sum ^= mat[idx];
        }
        vec >>= 1;
        idx += 1;
    }
    sum
}

fn gf2_matrix_square_u64(square: &mut [u64; 64], mat: &[u64; 64]) {
    for n in 0..64 {
        square[n] = gf2_matrix_times_u64(mat, mat[n]);
    }
}

fn crc64_combine_poly(mut crc1: u64, crc2: u64, mut len2: u64, poly: u64) -> u64 {
    if len2 == 0 {
        return crc1;
    }
    let mut odd = [0u64; 64];
    let mut even = [0u64; 64];
    odd[0] = poly;
    let mut row = 1u64;
    for slot in odd.iter_mut().skip(1) {
        *slot = row;
        row <<= 1;
    }
    gf2_matrix_square_u64(&mut even, &odd);
    gf2_matrix_square_u64(&mut odd, &even);

    loop {
        gf2_matrix_square_u64(&mut even, &odd);
        if (len2 & 1) != 0 {
            crc1 = gf2_matrix_times_u64(&even, crc1);
        }
        len2 >>= 1;
        if len2 == 0 {
            break;
        }
        gf2_matrix_square_u64(&mut odd, &even);
        if (len2 & 1) != 0 {
            crc1 = gf2_matrix_times_u64(&odd, crc1);
        }
        len2 >>= 1;
        if len2 == 0 {
            break;
        }
    }
    crc1 ^ crc2
}

/// Combines two CRC-64/NVME digests such that
/// `crc64_nvme_combine(crc(A), crc(B), B.len()) == crc(A || B)`.
pub fn crc64_nvme_combine(crc1: u64, crc2: u64, len2: u64) -> u64 {
    crc64_combine_poly(crc1, crc2, len2, CRC64_NVME_POLY)
}

/// Combines two CRC-64/ECMA-182 digests such that
/// `crc64_ecma_combine(crc(A), crc(B), B.len()) == crc(A || B)`.
///
/// Used to assemble full-object `x-oss-hash-crc64ecma` / `x-cos-hash-crc64ecma` /
/// `x-bce-content-crc64ecma` values across multipart upload parts in O(log(len2)) time.
pub fn crc64_ecma_combine(crc1: u64, crc2: u64, len2: u64) -> u64 {
    crc64_combine_poly(crc1, crc2, len2, CRC64_ECMA_POLY)
}

// ============================================================================
// ChecksumAlgorithm & Single-Pass MultiHasher
// ============================================================================

/// Standard S3 object checksum algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChecksumAlgorithm {
    Crc32,
    Crc32c,
    Crc64Nvme,
    Sha1,
    Sha256,
}

impl ChecksumAlgorithm {
    pub const ALL: [Self; 5] = [
        Self::Crc32,
        Self::Crc32c,
        Self::Crc64Nvme,
        Self::Sha1,
        Self::Sha256,
    ];

    /// Standard uppercase S3 algorithm name (`CRC32`, `CRC32C`, `CRC64NVME`, `SHA1`, `SHA256`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Crc32 => "CRC32",
            Self::Crc32c => "CRC32C",
            Self::Crc64Nvme => "CRC64NVME",
            Self::Sha1 => "SHA1",
            Self::Sha256 => "SHA256",
        }
    }

    /// S3 HTTP header name (`x-amz-checksum-{crc32,crc32c,crc64nvme,sha1,sha256}`).
    pub fn header_name(self) -> &'static str {
        match self {
            Self::Crc32 => "x-amz-checksum-crc32",
            Self::Crc32c => "x-amz-checksum-crc32c",
            Self::Crc64Nvme => "x-amz-checksum-crc64nvme",
            Self::Sha1 => "x-amz-checksum-sha1",
            Self::Sha256 => "x-amz-checksum-sha256",
        }
    }

    /// S3 XML element name (`ChecksumCRC32`, `ChecksumCRC32C`, `ChecksumCRC64NVME`, `ChecksumSHA1`, `ChecksumSHA256`).
    pub fn xml_element_name(self) -> &'static str {
        match self {
            Self::Crc32 => "ChecksumCRC32",
            Self::Crc32c => "ChecksumCRC32C",
            Self::Crc64Nvme => "ChecksumCRC64NVME",
            Self::Sha1 => "ChecksumSHA1",
            Self::Sha256 => "ChecksumSHA256",
        }
    }

    /// Persisted DTFS inode xattr name (`user.s3-checksum-*`).
    pub fn xattr_name(self) -> &'static str {
        match self {
            Self::Crc32 => "user.s3-checksum-crc32",
            Self::Crc32c => "user.s3-checksum-crc32c",
            Self::Crc64Nvme => "user.s3-checksum-crc64nvme",
            Self::Sha1 => "user.s3-checksum-sha1",
            Self::Sha256 => "user.s3-checksum-sha256",
        }
    }

    /// Raw binary digest length in bytes.
    pub fn raw_len(self) -> usize {
        match self {
            Self::Crc32 | Self::Crc32c => 4,
            Self::Crc64Nvme => 8,
            Self::Sha1 => 20,
            Self::Sha256 => 32,
        }
    }

    /// Parses an `x-amz-checksum-algorithm` / `x-amz-sdk-checksum-algorithm` value (case-insensitive).
    pub fn from_algorithm_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_uppercase().as_str() {
            "CRC32" => Some(Self::Crc32),
            "CRC32C" => Some(Self::Crc32c),
            "CRC64NVME" => Some(Self::Crc64Nvme),
            "SHA1" => Some(Self::Sha1),
            "SHA256" => Some(Self::Sha256),
            _ => None,
        }
    }

    /// Parses an `x-amz-checksum-*` HTTP header name (case-insensitive).
    pub fn from_header_name(header: &str) -> Option<Self> {
        match header.trim().to_ascii_lowercase().as_str() {
            "x-amz-checksum-crc32" => Some(Self::Crc32),
            "x-amz-checksum-crc32c" => Some(Self::Crc32c),
            "x-amz-checksum-crc64nvme" => Some(Self::Crc64Nvme),
            "x-amz-checksum-sha1" => Some(Self::Sha1),
            "x-amz-checksum-sha256" => Some(Self::Sha256),
            _ => None,
        }
    }

    /// Computes raw big-endian digest bytes for a single buffer.
    pub fn hash_bytes(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Crc32 => Crc32::digest(data).to_be_bytes().to_vec(),
            Self::Crc32c => Crc32c::digest(data).to_be_bytes().to_vec(),
            Self::Crc64Nvme => Crc64Nvme::digest(data).to_be_bytes().to_vec(),
            Self::Sha1 => Sha1::digest(data).to_vec(),
            Self::Sha256 => Sha256::digest(data).to_vec(),
        }
    }

    /// Computes standard Base64-encoded checksum for a single buffer.
    pub fn hash_base64(self, data: &[u8]) -> String {
        STANDARD.encode(self.hash_bytes(data))
    }
}

/// Computes MD5 + SHA-256 + CRC-64/ECMA-182 + any requested S3 `ChecksumAlgorithm`(s)
/// in a single streaming pass with zero payload buffering.
#[derive(Clone)]
pub struct MultiHasher {
    md5: Md5,
    sha256: Sha256,
    crc64_ecma: Crc64EcmaHasher,
    crc32: Option<Crc32>,
    crc32c: Option<Crc32c>,
    crc64nvme: Option<Crc64Nvme>,
    sha1: Option<Sha1>,
    requested: BTreeSet<ChecksumAlgorithm>,
    bytes_hashed: u64,
}

impl Default for MultiHasher {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for MultiHasher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MultiHasher")
            .field("requested", &self.requested)
            .field("bytes_hashed", &self.bytes_hashed)
            .finish()
    }
}

impl MultiHasher {
    /// Creates a hasher that always computes MD5, SHA-256, and CRC-64/ECMA-182.
    pub fn new() -> Self {
        Self {
            md5: Md5::new(),
            sha256: Sha256::new(),
            crc64_ecma: Crc64EcmaHasher::new(),
            crc32: None,
            crc32c: None,
            crc64nvme: None,
            sha1: None,
            requested: BTreeSet::new(),
            bytes_hashed: 0,
        }
    }

    /// Creates a hasher with the given S3 checksum algorithms enabled in addition to
    /// MD5, SHA-256, and CRC-64/ECMA-182.
    pub fn with_algorithms<I>(algs: I) -> Self
    where
        I: IntoIterator<Item = ChecksumAlgorithm>,
    {
        let mut h = Self::new();
        for alg in algs {
            h.enable(alg);
        }
        h
    }

    /// Enables an additional `ChecksumAlgorithm` before feeding bytes.
    pub fn enable(&mut self, alg: ChecksumAlgorithm) {
        self.requested.insert(alg);
        match alg {
            ChecksumAlgorithm::Crc32 => {
                self.crc32.get_or_insert_with(Crc32::new);
            }
            ChecksumAlgorithm::Crc32c => {
                self.crc32c.get_or_insert_with(Crc32c::new);
            }
            ChecksumAlgorithm::Crc64Nvme => {
                self.crc64nvme.get_or_insert_with(Crc64Nvme::new);
            }
            ChecksumAlgorithm::Sha1 => {
                self.sha1.get_or_insert_with(Sha1::new);
            }
            ChecksumAlgorithm::Sha256 => {}
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        self.bytes_hashed = self.bytes_hashed.saturating_add(data.len() as u64);
        self.md5.update(data);
        self.sha256.update(data);
        self.crc64_ecma.update(data);
        if let Some(ref mut h) = self.crc32 {
            h.update(data);
        }
        if let Some(ref mut h) = self.crc32c {
            h.update(data);
        }
        if let Some(ref mut h) = self.crc64nvme {
            h.update(data);
        }
        if let Some(ref mut h) = self.sha1 {
            h.update(data);
        }
    }

    pub fn bytes_hashed(&self) -> u64 {
        self.bytes_hashed
    }

    pub fn finalize(self) -> ChecksumResults {
        let mut md5_out = [0u8; 16];
        md5_out.copy_from_slice(&self.md5.finalize());
        let mut sha256_out = [0u8; 32];
        sha256_out.copy_from_slice(&self.sha256.finalize());
        ChecksumResults {
            md5: md5_out,
            sha256: sha256_out,
            crc64_ecma: self.crc64_ecma.finalize(),
            crc32: self.crc32.map(Crc32::finalize),
            crc32c: self.crc32c.map(Crc32c::finalize),
            crc64nvme: self.crc64nvme.map(Crc64Nvme::finalize),
            sha1: self.sha1.map(Sha1::finalize),
            requested: self.requested,
            bytes_hashed: self.bytes_hashed,
        }
    }
}

/// Completed digest results from a `MultiHasher`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChecksumResults {
    pub md5: [u8; 16],
    pub sha256: [u8; 32],
    pub crc64_ecma: u64,
    pub crc32: Option<u32>,
    pub crc32c: Option<u32>,
    pub crc64nvme: Option<u64>,
    pub sha1: Option<[u8; 20]>,
    pub requested: BTreeSet<ChecksumAlgorithm>,
    pub bytes_hashed: u64,
}

impl ChecksumResults {
    pub fn md5_base64(&self) -> String {
        STANDARD.encode(self.md5)
    }

    pub fn md5_hex(&self) -> String {
        hex::encode(self.md5)
    }

    pub fn sha256_hex(&self) -> String {
        hex::encode(self.sha256)
    }

    pub fn sha256_base64(&self) -> String {
        STANDARD.encode(self.sha256)
    }

    pub fn crc64_ecma_decimal(&self) -> String {
        self.crc64_ecma.to_string()
    }

    /// Returns raw big-endian digest bytes for `alg` if computed.
    pub fn raw_bytes(&self, alg: ChecksumAlgorithm) -> Option<Vec<u8>> {
        match alg {
            ChecksumAlgorithm::Crc32 => self.crc32.map(|v| v.to_be_bytes().to_vec()),
            ChecksumAlgorithm::Crc32c => self.crc32c.map(|v| v.to_be_bytes().to_vec()),
            ChecksumAlgorithm::Crc64Nvme => self.crc64nvme.map(|v| v.to_be_bytes().to_vec()),
            ChecksumAlgorithm::Sha1 => self.sha1.map(|v| v.to_vec()),
            ChecksumAlgorithm::Sha256 => Some(self.sha256.to_vec()),
        }
    }

    /// Returns standard Base64 checksum string for `alg` if computed.
    pub fn base64(&self, alg: ChecksumAlgorithm) -> Option<String> {
        self.raw_bytes(alg).map(|b| STANDARD.encode(b))
    }

    /// Returns Base64 checksum values for all algorithms explicitly requested via `MultiHasher`.
    pub fn requested_base64_map(&self) -> BTreeMap<ChecksumAlgorithm, String> {
        let mut out = BTreeMap::new();
        for &alg in &self.requested {
            if let Some(val) = self.base64(alg) {
                out.insert(alg, val);
            }
        }
        out
    }

    /// Verifies a client-supplied `Content-MD5` base64 header against the computed MD5.
    pub fn verify_content_md5(&self, expected_b64: &str) -> Result<(), S3Error> {
        let decoded = STANDARD
            .decode(expected_b64.trim())
            .map_err(|_| S3Error::invalid_digest("The Content-MD5 you specified is not valid."))?;
        if decoded.len() != 16 {
            return Err(S3Error::invalid_digest(
                "The Content-MD5 you specified is not valid.",
            ));
        }
        if decoded.as_slice() != self.md5.as_slice() {
            return Err(S3Error::bad_digest(
                "The Content-MD5 you specified did not match what we received.",
            ));
        }
        Ok(())
    }

    /// Verifies a client-supplied `x-amz-checksum-*` base64 value against the computed digest.
    pub fn verify_base64(&self, alg: ChecksumAlgorithm, expected_b64: &str) -> Result<(), S3Error> {
        let decoded = STANDARD.decode(expected_b64.trim()).map_err(|_| {
            S3Error::invalid_request(format!(
                "Value for {} header is invalid.",
                alg.header_name()
            ))
        })?;
        if decoded.len() != alg.raw_len() {
            return Err(S3Error::invalid_request(format!(
                "Value for {} header is invalid.",
                alg.header_name()
            )));
        }
        let actual = self.raw_bytes(alg).ok_or_else(|| {
            S3Error::internal_error(format!("Checksum {} was not computed", alg.as_str()))
        })?;
        if decoded != actual {
            return Err(S3Error::bad_digest(format!(
                "The {} you specified did not match the calculated checksum.",
                alg.as_str()
            )));
        }
        Ok(())
    }
}

/// Computes an S3 composite multipart checksum of the form `base64(hash(concat(part_raw_digests)))-N`.
///
/// Used by AWS S3 `COMPOSITE` multipart checksums for `CRC32`, `CRC32C`, `SHA1`, and `SHA256`.
/// Note: AWS S3 `CRC64NVME` multipart uploads use `FULL_OBJECT` checksums (without `-N`) computed
/// via GF(2) CRC64-NVME combination; use [`full_object_multipart_checksum`] or [`multipart_checksum`]
/// when part byte lengths are available. If called with `ChecksumAlgorithm::Crc64Nvme`, this
/// function computes `base64(crc64nvme(concat(part_raw_digests)))-N` as a deterministic fallback.
pub fn composite_multipart_checksum(alg: ChecksumAlgorithm, part_raw_digests: &[Vec<u8>]) -> String {
    let total_bytes: usize = part_raw_digests.iter().map(Vec::len).sum();
    let mut concat = Vec::with_capacity(total_bytes);
    for d in part_raw_digests {
        concat.extend_from_slice(d);
    }
    let digest = alg.hash_bytes(&concat);
    format!("{}-{}", STANDARD.encode(digest), part_raw_digests.len())
}

/// Computes an S3 `FULL_OBJECT` multipart checksum by algebraically combining per-part CRC digests
/// using each part's byte length (`(raw_be_digest, part_byte_len)`).
///
/// Supported for `CRC32`, `CRC32C`, and `CRC64NVME` (standard AWS S3 full-object checksums,
/// encoded as raw Base64 with NO `-N` suffix). Returns `None` for `SHA1`/`SHA256` or if any part
/// digest has an unexpected byte length.
pub fn full_object_multipart_checksum(
    alg: ChecksumAlgorithm,
    parts: &[(&[u8], u64)],
) -> Option<String> {
    match alg {
        ChecksumAlgorithm::Crc32 => {
            let mut acc = 0u32;
            for &(raw, len) in parts {
                let bytes: [u8; 4] = raw.try_into().ok()?;
                let part_crc = u32::from_be_bytes(bytes);
                acc = crc32_combine(acc, part_crc, len);
            }
            Some(STANDARD.encode(acc.to_be_bytes()))
        }
        ChecksumAlgorithm::Crc32c => {
            let mut acc = 0u32;
            for &(raw, len) in parts {
                let bytes: [u8; 4] = raw.try_into().ok()?;
                let part_crc = u32::from_be_bytes(bytes);
                acc = crc32c_combine(acc, part_crc, len);
            }
            Some(STANDARD.encode(acc.to_be_bytes()))
        }
        ChecksumAlgorithm::Crc64Nvme => {
            let mut acc = 0u64;
            for &(raw, len) in parts {
                let bytes: [u8; 8] = raw.try_into().ok()?;
                let part_crc = u64::from_be_bytes(bytes);
                acc = crc64_nvme_combine(acc, part_crc, len);
            }
            Some(STANDARD.encode(acc.to_be_bytes()))
        }
        ChecksumAlgorithm::Sha1 | ChecksumAlgorithm::Sha256 => None,
    }
}

/// Computes the AWS S3 default multipart final checksum string for `alg`:
/// - `CRC64NVME` → `FULL_OBJECT` GF(2)-combined Base64 (no `-N` suffix, per AWS S3 spec).
/// - `CRC32`, `CRC32C`, `SHA1`, `SHA256` → `COMPOSITE` `base64(hash(concat(part_digests)))-N`.
pub fn multipart_checksum(alg: ChecksumAlgorithm, parts: &[(&[u8], u64)]) -> String {
    if alg == ChecksumAlgorithm::Crc64Nvme {
        if let Some(full) = full_object_multipart_checksum(alg, parts) {
            return full;
        }
    }
    let raw: Vec<Vec<u8>> = parts.iter().map(|(d, _)| d.to_vec()).collect();
    composite_multipart_checksum(alg, &raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha1_official_nist_rfc3174_vectors() {
        assert_eq!(
            hex::encode(Sha1::digest(b"")),
            "da39a3ee5e6b4b0d3255bfef95601890afd80709"
        );
        assert_eq!(
            hex::encode(Sha1::digest(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            hex::encode(Sha1::digest(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );
        assert_eq!(
            hex::encode(Sha1::digest(
                b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
            )),
            "a49b2446a02c645bf419f995b67091253a04a259"
        );

        // 1,000,000 'a's in streaming chunks
        let mut h = Sha1::new();
        let block = [b'a'; 1000];
        for _ in 0..1000 {
            h.update(&block);
        }
        assert_eq!(
            hex::encode(h.finalize()),
            "34aa973cd4c4daa4f61eeb2bdbad27316534016f"
        );

        // Streaming split across tricky block boundaries (55, 56, 63, 64, 65)
        let sample: Vec<u8> = (0..257u32).map(|i| (i * 31 % 251) as u8).collect();
        let expected = Sha1::digest(&sample);
        for step in [1usize, 3, 7, 55, 56, 63, 64, 65] {
            let mut s = Sha1::new();
            for chunk in sample.chunks(step) {
                s.update(chunk);
            }
            assert_eq!(s.finalize(), expected, "mismatch for step {step}");
        }
    }

    #[test]
    fn crc32_ieee_and_crc32c_castagnoli_vectors() {
        assert_eq!(Crc32::digest(b""), 0x0000_0000);
        assert_eq!(Crc32::digest(b"123456789"), 0xCBF4_3926);

        assert_eq!(Crc32c::digest(b""), 0x0000_0000);
        assert_eq!(Crc32c::digest(b"123456789"), 0xE306_9283);

        // RFC 3720 CRC32C test vectors
        assert_eq!(Crc32c::digest(&[0u8; 32]), 0x8A91_36AA);
        assert_eq!(Crc32c::digest(&[0xFFu8; 32]), 0x62A8_AB43);
        let asc: Vec<u8> = (0u8..32).collect();
        assert_eq!(Crc32c::digest(&asc), 0x46DD_794E);
        let desc: Vec<u8> = (0u8..32).rev().collect();
        assert_eq!(Crc32c::digest(&desc), 0x113F_DB5C);

        // Verify slicing-by-4 streaming matches single-shot across unaligned chunk sizes
        let data: Vec<u8> = (0..1027u32).map(|i| ((i * 73 + 19) & 0xff) as u8).collect();
        let exp32 = Crc32::digest(&data);
        let exp32c = Crc32c::digest(&data);
        for step in [1usize, 2, 3, 4, 5, 13, 64, 129] {
            let mut h32 = Crc32::new();
            let mut h32c = Crc32c::new();
            for c in data.chunks(step) {
                h32.update(c);
                h32c.update(c);
            }
            assert_eq!(h32.finalize(), exp32);
            assert_eq!(h32c.finalize(), exp32c);
        }
    }

    #[test]
    fn crc64_nvme_official_vectors() {
        assert_eq!(Crc64Nvme::digest(b""), 0x0000_0000_0000_0000);
        assert_eq!(Crc64Nvme::digest(b"123456789"), 0xAE8B_1486_0A79_9888);

        let mut h = Crc64Nvme::new();
        h.update(b"1234");
        h.update(b"56789");
        assert_eq!(h.finalize(), 0xAE8B_1486_0A79_9888);
    }

    #[test]
    fn crc_gf2_combine_matches_full_object_digest() {
        let a = b"hello world from part one! 0123456789";
        let b = b"and here is part two with arbitrary length!";
        let c = b"final part 3";
        let mut full = Vec::new();
        full.extend_from_slice(a);
        full.extend_from_slice(b);
        full.extend_from_slice(c);

        // CRC32 combine
        let ab32 = crc32_combine(Crc32::digest(a), Crc32::digest(b), b.len() as u64);
        let abc32 = crc32_combine(ab32, Crc32::digest(c), c.len() as u64);
        assert_eq!(abc32, Crc32::digest(&full));

        // CRC32C combine
        let ab32c = crc32c_combine(Crc32c::digest(a), Crc32c::digest(b), b.len() as u64);
        let abc32c = crc32c_combine(ab32c, Crc32c::digest(c), c.len() as u64);
        assert_eq!(abc32c, Crc32c::digest(&full));

        // CRC64NVME combine
        let ab64 = crc64_nvme_combine(Crc64Nvme::digest(a), Crc64Nvme::digest(b), b.len() as u64);
        let abc64 = crc64_nvme_combine(ab64, Crc64Nvme::digest(c), c.len() as u64);
        assert_eq!(abc64, Crc64Nvme::digest(&full));

        // Full-object helper matches direct CRC64NVME base64 of concatenated buffer
        let pa = ChecksumAlgorithm::Crc64Nvme.hash_bytes(a);
        let pb = ChecksumAlgorithm::Crc64Nvme.hash_bytes(b);
        let pc = ChecksumAlgorithm::Crc64Nvme.hash_bytes(c);
        let combined = multipart_checksum(
            ChecksumAlgorithm::Crc64Nvme,
            &[
                (&pa, a.len() as u64),
                (&pb, b.len() as u64),
                (&pc, c.len() as u64),
            ],
        );
        assert_eq!(combined, ChecksumAlgorithm::Crc64Nvme.hash_base64(&full));
        assert!(!combined.contains('-'));
    }

    #[test]
    fn composite_multipart_checksum_matches_s3_spec() {
        let p1 = ChecksumAlgorithm::Sha256.hash_bytes(b"part-one");
        let p2 = ChecksumAlgorithm::Sha256.hash_bytes(b"part-two");
        let mut concat = Vec::new();
        concat.extend_from_slice(&p1);
        concat.extend_from_slice(&p2);
        let expected = format!("{}-2", ChecksumAlgorithm::Sha256.hash_base64(&concat));
        assert_eq!(
            composite_multipart_checksum(ChecksumAlgorithm::Sha256, &[p1, p2]),
            expected
        );

        let c1 = ChecksumAlgorithm::Crc32.hash_bytes(b"123456789");
        let c2 = ChecksumAlgorithm::Crc32.hash_bytes(b"abcdef");
        let comp_c = composite_multipart_checksum(ChecksumAlgorithm::Crc32, &[c1.clone(), c2.clone()]);
        assert!(comp_c.ends_with("-2"));
    }

    #[test]
    fn multi_hasher_single_pass_and_verification() {
        let mut h = MultiHasher::with_algorithms(ChecksumAlgorithm::ALL);
        h.update(b"12345");
        h.update(b"6789");
        assert_eq!(h.bytes_hashed(), 9);
        let res = h.finalize();

        assert_eq!(res.crc32, Some(0xCBF4_3926));
        assert_eq!(res.crc32c, Some(0xE306_9283));
        assert_eq!(res.crc64nvme, Some(0xAE8B_1486_0A79_9888));
        assert_eq!(res.crc64_ecma, 0x995D_C9BB_DF19_39FA);
        assert_eq!(res.crc64_ecma_decimal(), "11051210869376104954");
        assert_eq!(
            res.sha1.map(hex::encode).as_deref(),
            Some("f7c3bc1d808e04732adf679965ccc34ca7ae3441")
        );
        assert_eq!(res.md5_hex(), "25f9e794323b453885f5181f1b624d0b");
        assert_eq!(
            res.sha256_hex(),
            "15e2b0d3c33891ebb0f1ef609ec419420c20e320ce94c65fbc8c3312448eb225"
        );

        assert!(res.verify_content_md5(&res.md5_base64()).is_ok());
        assert_eq!(
            res.verify_content_md5(&STANDARD.encode([0u8; 16]))
                .unwrap_err()
                .code,
            "BadDigest"
        );
        assert_eq!(
            res.verify_content_md5("not-valid-base64!!!").unwrap_err().code,
            "InvalidDigest"
        );

        for alg in ChecksumAlgorithm::ALL {
            let b64 = res.base64(alg).unwrap();
            assert!(res.verify_base64(alg, &b64).is_ok());
            let wrong = STANDARD.encode(vec![0u8; alg.raw_len()]);
            assert_eq!(res.verify_base64(alg, &wrong).unwrap_err().code, "BadDigest");
        }
    }

    #[test]
    fn algorithm_name_and_header_mapping() {
        for alg in ChecksumAlgorithm::ALL {
            assert_eq!(ChecksumAlgorithm::from_algorithm_name(alg.as_str()), Some(alg));
            assert_eq!(
                ChecksumAlgorithm::from_algorithm_name(&alg.as_str().to_ascii_lowercase()),
                Some(alg)
            );
            assert_eq!(
                ChecksumAlgorithm::from_header_name(alg.header_name()),
                Some(alg)
            );
            assert!(alg.xattr_name().starts_with("user.s3-checksum-"));
        }
        assert_eq!(ChecksumAlgorithm::from_algorithm_name("MD5"), None);
        assert_eq!(ChecksumAlgorithm::from_header_name("x-amz-checksum-foo"), None);
    }

    #[test]
    fn hmac_sha1_rfc2202_vectors() {
        // RFC 2202 test case 1
        assert_eq!(
            hex::encode(hmac_sha1(&[0x0bu8; 20], b"Hi There")),
            "b617318655057264e28bc0b6fb378c8ef146be00"
        );
        // RFC 2202 test case 2
        assert_eq!(
            hex::encode(hmac_sha1(b"Jefe", b"what do ya want for nothing?")),
            "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"
        );
        // RFC 2202 test case 3
        assert_eq!(
            hex::encode(hmac_sha1(&[0xaau8; 20], &[0xddu8; 50])),
            "125d7342b9ac11cd91a39af48aa17b4f63f175d3"
        );
        // RFC 2202 test case 6 (key longer than 64-byte block size)
        assert_eq!(
            hex::encode(hmac_sha1(
                &[0xaau8; 80],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "aa4ae5e15272d00e95705637ce8a3b55ed402112"
        );
    }

    #[test]
    fn crc64_ecma_vectors_streaming_and_combine() {
        // Exact vectors verified against Python oss2/alibabacloud_oss_v2/qcloud_cos crcmod & Go hash/crc64.ECMA
        assert_eq!(crc64_ecma(b""), 0x0000_0000_0000_0000);
        assert_eq!(crc64_ecma(b"123456789"), 0x995D_C9BB_DF19_39FA);
        assert_eq!(crc64_ecma(b"123456789"), 11_051_210_869_376_104_954u64);
        assert_eq!(crc64_ecma(b"hello world"), 0x5303_7ECD_EF23_52DA);
        assert_eq!(crc64_ecma(&[b'A'; 1000]), 0x9345_D6DC_3E88_3E68);

        // Verify slicing-by-4 streaming matches single-shot across unaligned chunk sizes
        let data: Vec<u8> = (0..1027u32).map(|i| ((i * 73 + 19) & 0xff) as u8).collect();
        let expected = crc64_ecma(&data);
        for step in [1usize, 2, 3, 4, 5, 13, 64, 129] {
            let mut h = Crc64EcmaHasher::new();
            for chunk in data.chunks(step) {
                h.update(chunk);
            }
            assert_eq!(h.value(), expected);
            assert_eq!(h.finalize(), expected, "mismatch for step {step}");
        }

        // Verify GF(2) combine matches Python alibabacloud_oss_v2.crc.Crc64.combine
        let a = b"hello world from part one! 0123456789";
        let b = b"and here is part two with arbitrary length!";
        let c = b"final part 3";
        let mut full = Vec::new();
        full.extend_from_slice(a);
        full.extend_from_slice(b);
        full.extend_from_slice(c);

        let ab = crc64_ecma_combine(crc64_ecma(a), crc64_ecma(b), b.len() as u64);
        let abc = crc64_ecma_combine(ab, crc64_ecma(c), c.len() as u64);
        assert_eq!(abc, crc64_ecma(&full));
        assert_eq!(abc, 0xE8FA_0872_8699_7127);
        assert_eq!(crc64_ecma_combine(crc64_ecma(a), 0, 0), crc64_ecma(a));
    }
}
