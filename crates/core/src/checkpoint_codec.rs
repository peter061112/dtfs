//! Bounded zlib envelope for the existing JSON checkpoint schema.
use crate::{Error, Result};
use miniz_oxide::{
    deflate::{core::CompressorOxide, stream::deflate, CompressionLevel},
    inflate::stream::{inflate, InflateState},
    DataFormat, MZFlush, MZStatus,
};
use serde::{de::DeserializeOwned, Serialize};
use std::io::{self, BufReader, BufWriter, Read, Write};

const MAGIC: &[u8; 8] = b"DTFSZ001";
/// Segmented checkpoint envelope (v2): manifest and `metadata/seg/<sha>`
/// payloads share this magic so readers can branch before decoding.
pub(crate) const MAGIC_V2: &[u8; 8] = b"DTFSC002";
/// Paged two-tier cold-metadata checkpoint envelope (v3): manifest and L1
/// directory blocks (`metadata/pd/<sha>`) share this magic.
pub(crate) const MAGIC_V3: &[u8; 8] = b"DTFSC003";
const HEADER_BYTES: usize = MAGIC.len() + 8;
const IO_BYTES: usize = 32 * 1024;
// Includes the codec's dictionary, Huffman tables and bounded I/O scratch.
// The stored checkpoint Vec is charged separately against the metadata limit.
pub(crate) const MEMORY_HEADROOM_BYTES: u64 = 1 << 20;

struct Encoder {
    state: Box<CompressorOxide>,
    stored: Vec<u8>,
    logical_bytes: usize,
    limit: usize,
}

impl Encoder {
    fn new_with_magic(magic: &[u8; 8], limit: usize) -> io::Result<Self> {
        let mut encoder = Self {
            state: Box::new(CompressorOxide::with_format_and_level(
                DataFormat::Zlib,
                CompressionLevel::BestSpeed,
            )),
            stored: Vec::new(),
            logical_bytes: 0,
            limit,
        };
        encoder.append(magic)?;
        encoder.append(&[0; 8])?;
        Ok(encoder)
    }

    fn append(&mut self, output: &[u8]) -> io::Result<()> {
        let end = self
            .stored
            .len()
            .checked_add(output.len())
            .filter(|&end| end <= self.limit)
            .ok_or_else(|| io::Error::from_raw_os_error(libc::EFBIG))?;
        if end > self.stored.capacity() {
            let capacity = self
                .stored
                .capacity()
                .saturating_mul(2)
                .max(4096)
                .max(end)
                .min(self.limit);
            self.stored
                .try_reserve_exact(capacity - self.stored.len())
                .map_err(|_| io::Error::from_raw_os_error(libc::ENOMEM))?;
        }
        self.stored.extend_from_slice(output);
        Ok(())
    }

    fn emit(&mut self, mut input: &[u8], flush: MZFlush) -> io::Result<()> {
        let mut output = [0; IO_BYTES];
        loop {
            let result = deflate(&mut self.state, input, &mut output, flush);
            input = &input[result.bytes_consumed..];
            self.append(&output[..result.bytes_written])?;
            match result.status {
                Ok(MZStatus::StreamEnd) if input.is_empty() && flush == MZFlush::Finish => {
                    return Ok(())
                }
                Ok(MZStatus::Ok) if input.is_empty() && flush == MZFlush::None => return Ok(()),
                Ok(MZStatus::Ok) if result.bytes_consumed != 0 || result.bytes_written != 0 => {}
                _ => return Err(io::Error::from_raw_os_error(libc::EIO)),
            }
        }
    }

    fn finish(mut self) -> io::Result<Vec<u8>> {
        self.emit(&[], MZFlush::Finish)?;
        self.stored[MAGIC.len()..HEADER_BYTES]
            .copy_from_slice(&(self.logical_bytes as u64).to_le_bytes());
        Ok(self.stored)
    }
}

impl Write for Encoder {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        if input.is_empty() {
            return Ok(0);
        }
        let logical_bytes = self
            .logical_bytes
            .checked_add(input.len())
            .filter(|&size| size <= self.limit)
            .ok_or_else(|| io::Error::from_raw_os_error(libc::ENOMEM))?;
        self.emit(input, MZFlush::None)?;
        self.logical_bytes = logical_bytes;
        Ok(input.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn encode_error(code: i32) -> Error {
    let message = match code {
        libc::EFBIG => "compressed checkpoint exceeds stored metadata budget",
        libc::ENOMEM => "checkpoint exceeds logical metadata budget or allocation failed",
        _ => "checkpoint compression failed",
    };
    Error::new(code, message)
}

pub(crate) fn encode<T: Serialize + ?Sized>(value: &T, limit: usize) -> Result<Vec<u8>> {
    encode_with_magic(MAGIC, value, limit)
}

/// Compress an arbitrary byte string into the `DTFSC002` envelope.
///
/// KEP (`crate::kep`) segment payloads are raw KEP v1 record batches, not
/// JSON; they reuse the same framed zlib layout so every KEP object carries
/// the same magic/bound discipline as the native segment class.
pub(crate) fn encode_raw_v2(bytes: &[u8], limit: usize) -> Result<Vec<u8>> {
    let io_error = |error: io::Error| encode_error(error.raw_os_error().unwrap_or(libc::EIO));
    let mut encoder = Encoder::new_with_magic(MAGIC_V2, limit).map_err(io_error)?;
    encoder.write_all(bytes).map_err(io_error)?;
    encoder.finish().map_err(io_error)
}

/// Decode a `DTFSC002` envelope whose logical payload is raw bytes.
pub(crate) fn decode_raw_v2(bytes: &[u8], limit: usize) -> Result<Vec<u8>> {
    if bytes.len() > limit {
        return Err(Error::new(
            libc::EFBIG,
            "checkpoint exceeds stored metadata budget",
        ));
    }
    let Some((remaining, input)) = zlib_header_with(MAGIC_V2, bytes)? else {
        return Err(Error::new(libc::EINVAL, "missing checkpoint v2 envelope"));
    };
    if remaining > limit {
        return Err(Error::new(
            libc::ENOMEM,
            "checkpoint exceeds logical metadata budget",
        ));
    }
    let mut reader = Decoder {
        state: InflateState::new_boxed(DataFormat::Zlib),
        input,
        remaining,
        ended: false,
    };
    let mut out = Vec::new();
    out.try_reserve_exact(remaining)
        .map_err(|_| Error::new(libc::ENOMEM, "checkpoint exceeds logical metadata budget"))?;
    reader
        .read_to_end(&mut out)
        .map_err(|error| Error::new(libc::EIO, error.to_string()))?;
    if !reader.ended || out.len() != remaining {
        return Err(Error::new(libc::EIO, "checkpoint zlib stream has no end"));
    }
    Ok(out)
}

pub(crate) fn encode_v2<T: Serialize + ?Sized>(value: &T, limit: usize) -> Result<Vec<u8>> {
    encode_with_magic(MAGIC_V2, value, limit)
}

pub(crate) fn encode_v3<T: Serialize + ?Sized>(value: &T, limit: usize) -> Result<Vec<u8>> {
    encode_with_magic(MAGIC_V3, value, limit)
}

fn encode_with_magic<T: Serialize + ?Sized>(
    magic: &[u8; 8],
    value: &T,
    limit: usize,
) -> Result<Vec<u8>> {
    let io_error = |error: io::Error| encode_error(error.raw_os_error().unwrap_or(libc::EIO));
    let encoder = Encoder::new_with_magic(magic, limit).map_err(io_error)?;
    let mut writer = BufWriter::with_capacity(IO_BYTES, encoder);
    serde_json::to_writer(&mut writer, value).map_err(|error| match error.io_error_kind() {
        Some(io::ErrorKind::FileTooLarge) => encode_error(libc::EFBIG),
        Some(io::ErrorKind::OutOfMemory) => encode_error(libc::ENOMEM),
        Some(_) => encode_error(libc::EIO),
        None => error.into(),
    })?;
    writer
        .into_inner()
        .map_err(|error| io_error(error.into_error()))?
        .finish()
        .map_err(io_error)
}

struct Decoder<'a> {
    state: Box<InflateState>,
    input: &'a [u8],
    remaining: usize,
    ended: bool,
}

impl Read for Decoder<'_> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if self.ended || output.is_empty() {
            return Ok(0);
        }
        // Allow one extra byte only to detect a stream exceeding its declaration.
        let bound = output.len().min(self.remaining.saturating_add(1));
        let invalid =
            || io::Error::new(io::ErrorKind::InvalidData, "invalid checkpoint zlib stream");
        loop {
            let result = inflate(
                &mut self.state,
                self.input,
                &mut output[..bound],
                MZFlush::None,
            );
            self.input = &self.input[result.bytes_consumed..];
            self.remaining = self
                .remaining
                .checked_sub(result.bytes_written)
                .ok_or_else(invalid)?;
            match result.status {
                Ok(MZStatus::StreamEnd) if self.input.is_empty() && self.remaining == 0 => {
                    self.ended = true;
                    return Ok(result.bytes_written);
                }
                Ok(MZStatus::Ok) if result.bytes_written != 0 => return Ok(result.bytes_written),
                Ok(MZStatus::Ok) if result.bytes_consumed != 0 => {}
                _ => return Err(invalid()),
            }
        }
    }
}

fn zlib_header(bytes: &[u8]) -> Result<Option<(usize, &[u8])>> {
    zlib_header_with(MAGIC, bytes)
}

fn zlib_header_with<'a>(magic: &[u8; 8], bytes: &'a [u8]) -> Result<Option<(usize, &'a [u8])>> {
    let Some(envelope) = bytes.strip_prefix(magic) else {
        return Ok(None);
    };
    let (length, input) = envelope
        .split_at_checked(8)
        .ok_or_else(|| Error::new(libc::EIO, "truncated checkpoint zlib header"))?;
    let length = usize::try_from(u64::from_le_bytes(
        length.try_into().expect("fixed length field"),
    ))
    .map_err(|_| Error::new(libc::ENOMEM, "checkpoint exceeds logical metadata budget"))?;
    Ok(Some((length, input)))
}

pub(crate) fn logical_size(bytes: &[u8]) -> Result<usize> {
    if let Some((length, _)) = zlib_header_with(MAGIC, bytes)? {
        return Ok(length);
    }
    if let Some((length, _)) = zlib_header_with(MAGIC_V2, bytes)? {
        return Ok(length);
    }
    if let Some((length, _)) = zlib_header_with(MAGIC_V3, bytes)? {
        return Ok(length);
    }
    Ok(bytes.len())
}

pub(crate) fn is_v2(bytes: &[u8]) -> bool {
    bytes.starts_with(MAGIC_V2)
}

pub(crate) fn is_v3(bytes: &[u8]) -> bool {
    bytes.starts_with(MAGIC_V3)
}

/// Decode a `DTFSC002` envelope. Unlike the v1 path there is no plain-JSON
/// fallback: v2 payloads are always framed, and a missing magic is an error
/// so callers branch on `is_v2` first.
pub(crate) fn decode_v2<T: DeserializeOwned>(bytes: &[u8], limit: usize) -> Result<T> {
    decode_with_magic(MAGIC_V2, bytes, limit)
}

/// Decode a `DTFSC003` paged cold-metadata manifest or L1 directory block.
pub(crate) fn decode_v3<T: DeserializeOwned>(bytes: &[u8], limit: usize) -> Result<T> {
    decode_with_magic(MAGIC_V3, bytes, limit)
}

fn decode_with_magic<T: DeserializeOwned>(
    magic: &[u8; 8],
    bytes: &[u8],
    limit: usize,
) -> Result<T> {
    if bytes.len() > limit {
        return Err(Error::new(
            libc::EFBIG,
            "checkpoint exceeds stored metadata budget",
        ));
    }
    let Some((remaining, input)) = zlib_header_with(magic, bytes)? else {
        return Err(Error::new(libc::EINVAL, "missing framed checkpoint envelope"));
    };
    if remaining > limit {
        return Err(Error::new(
            libc::ENOMEM,
            "checkpoint exceeds logical metadata budget",
        ));
    }
    let mut reader = BufReader::with_capacity(
        IO_BYTES,
        Decoder {
            state: InflateState::new_boxed(DataFormat::Zlib),
            input,
            remaining,
            ended: false,
        },
    );
    let decoded = serde_json::from_reader(&mut reader).map_err(|error| {
        if error.is_io() {
            Error::new(libc::EIO, error.to_string())
        } else {
            error.into()
        }
    })?;
    if !reader.into_inner().ended {
        return Err(Error::new(libc::EIO, "checkpoint zlib stream has no end"));
    }
    Ok(decoded)
}

pub(crate) fn decode<T: DeserializeOwned>(bytes: &[u8], limit: usize) -> Result<T> {
    if bytes.len() > limit {
        return Err(Error::new(
            libc::EFBIG,
            "checkpoint exceeds stored metadata budget",
        ));
    }
    let Some((remaining, input)) = zlib_header(bytes)? else {
        return serde_json::from_slice(bytes).map_err(Into::into);
    };
    if remaining > limit {
        return Err(Error::new(
            libc::ENOMEM,
            "checkpoint exceeds logical metadata budget",
        ));
    }
    let mut reader = BufReader::with_capacity(
        IO_BYTES,
        Decoder {
            state: InflateState::new_boxed(DataFormat::Zlib),
            input,
            remaining,
            ended: false,
        },
    );
    let decoded = serde_json::from_reader(&mut reader).map_err(|error| {
        if error.is_io() {
            Error::new(libc::EIO, error.to_string())
        } else {
            error.into()
        }
    })?;
    if !reader.into_inner().ended {
        return Err(Error::new(libc::EIO, "checkpoint zlib stream has no end"));
    }
    Ok(decoded)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn streams_large_checkpoint_and_accepts_plain_json() {
        let mut seed = 0x1a2b3c4d_u64;
        let value: Vec<_> = (0..IO_BYTES / 2)
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                seed
            })
            .collect();
        let plain = serde_json::to_vec(&value).unwrap();
        let encoded = encode(&value, plain.len()).unwrap();
        assert!(encoded.starts_with(MAGIC));
        assert!(encoded.len() > IO_BYTES);
        assert!(encoded.len() < plain.len());
        assert_eq!(decode::<Vec<u64>>(&encoded, plain.len()).unwrap(), value);
        assert_eq!(decode::<Vec<u64>>(&plain, plain.len()).unwrap(), value);
    }

    #[test]
    fn distinguishes_stored_and_logical_size_limits() {
        assert_eq!(encode(&42, 2).unwrap_err().code, libc::EFBIG);
        assert_eq!(
            encode(&"a".repeat(IO_BYTES), 128).unwrap_err().code,
            libc::ENOMEM
        );
        let data = "a".repeat(4096);
        let encoded = encode(&data, 4098).unwrap();
        assert!(encoded.len() < 128);
        assert_eq!(
            decode::<String>(&encoded, 128).unwrap_err().code,
            libc::ENOMEM
        );
        assert_eq!(
            decode::<String>(&encoded, encoded.len() - 1)
                .unwrap_err()
                .code,
            libc::EFBIG
        );
    }

    #[test]
    fn rejects_truncated_corrupt_and_extra_data() {
        let data = "a".repeat(IO_BYTES * 2);
        let encoded = encode(&data, data.len() + 2).unwrap();
        for end in [HEADER_BYTES - 1, HEADER_BYTES, encoded.len() - 1] {
            assert!(decode::<String>(&encoded[..end], data.len() + 2).is_err());
        }
        let mut corrupt = encoded.clone();
        *corrupt.last_mut().unwrap() ^= 1;
        assert!(decode::<String>(&corrupt, data.len() + 2).is_err());
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert!(decode::<String>(&trailing, data.len() + 2).is_err());
        for length in [data.len() + 1, data.len() + 3] {
            let mut wrong_length = encoded.clone();
            wrong_length[MAGIC.len()..HEADER_BYTES].copy_from_slice(&(length as u64).to_le_bytes());
            assert!(decode::<String>(&wrong_length, length).is_err());
        }
    }

    #[test]
    fn logical_size_supports_v1_and_v2_headers() {
        let payload = "dtfs-v021-checkpoint-payload".repeat(64);
        let plain = serde_json::to_vec(&payload).unwrap();
        let v1 = encode(&payload, plain.len()).unwrap();
        let v2 = encode_with_magic(MAGIC_V2, &payload, plain.len()).unwrap();
        assert!(v1.starts_with(MAGIC));
        assert!(v2.starts_with(MAGIC_V2));
        assert_eq!(logical_size(&v1).unwrap(), plain.len());
        assert_eq!(logical_size(&v2).unwrap(), plain.len());
        assert!(logical_size(&v2[..HEADER_BYTES - 1]).is_err());
        assert_eq!(logical_size(b"NOTAMAGIC12345678").unwrap(), 17);
    }
}
