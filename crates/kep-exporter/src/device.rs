//! `/dev/dtfs_srv` KEP v1 device client (design §1.1/§1.6).
//!
//! The device serves one 16-byte export frame per `read(2)`:
//! `{ len: u32, class: u32, seq: u64 }` (native endian, little-endian on
//! every supported host) followed by `len` payload bytes. Export classes and
//! ioctls are frozen in `kernel/srv/dtfs_srv_control.h`.
//!
//! Only `CHECKPOINT` (record stream) and `CONTENT` (staged chunk bytes) are
//! used here; content is staged with `IOC_CHUNK_READ` (the kernel switches
//! the file's export class to `CONTENT` on success), read once, and
//! acknowledged with `IOC_CHUNK_ACK`; reads between the two classes switch
//! `IOC_SET_EXPORT_CLASS` back to `CHECKPOINT`.
//!
//! Fail-closed framing: every read is validated against its declared frame
//! length, and a record that would exceed the consumer bound is reported as
//! a bounded `EMSGSIZE` (or `EIO` for a short device write) instead of being
//! parsed as a truncated record. Retryable stream conditions (`EAGAIN` =
//! idle, `EBUSY` = transient kernel backpressure) become [`StreamStep::Idle`]
//! so the export loop backs off instead of treating them as terminal;
//! `-ENODATA` stays an error for the loop to turn into a baseline request.
use dtfs_core::kep::publish::{ContentSource, ExportSource, StreamStep};
use dtfs_core::kep::record::{KEP_BODY_MAX, KEP_HDR_BYTES};
use dtfs_core::{Error, Result};
use std::os::unix::io::AsRawFd;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

pub const FRAME_BYTES: usize = 16;
#[allow(dead_code)] // frozen numbering; STATS/EVENTS are not consumed here
pub const CLASS_STATS: u32 = 1;
#[allow(dead_code)]
pub const CLASS_EVENTS: u32 = 2;
pub const CLASS_CHECKPOINT: u32 = 3;
pub const CLASS_CONTENT: u32 = 4;

#[allow(dead_code)] // resume is wired for the K4 restart path
pub const CHECKPOINT_RESUME: u32 = 1 << 0;
pub const CHECKPOINT_BASELINE: u32 = 1 << 1;
#[allow(dead_code)]
pub const CHECKPOINT_WAIT: u32 = 1 << 2;

/// Kernel export content cap: `IOC_CHUNK_READ` refuses one payload larger
/// than `DTFS_MAX_PAYLOAD` (`kernel/dtf1_proto.h`, 1 MiB). The exporter
/// clamps its own content bound to this so an oversized extent fails as a
/// bounded local `EINVAL` instead of a kernel round trip.
pub const KERNEL_CONTENT_MAX: u64 = 1 << 20;

const IOC_MAGIC: u64 = 0xD7;

const fn iow(nr: u32, size: u32) -> libc::c_ulong {
    ((1u64 << 30) | ((size as u64) << 16) | (IOC_MAGIC << 8) | nr as u64) as libc::c_ulong
}

#[allow(dead_code)] // frozen encoding; GET is not consumed here
const fn ior(nr: u32, size: u32) -> libc::c_ulong {
    ((2u64 << 30) | ((size as u64) << 16) | (IOC_MAGIC << 8) | nr as u64) as libc::c_ulong
}

/// `_IOW(0xD7, 1, __u32)`
pub const IOC_SET_EXPORT_CLASS: libc::c_ulong = iow(1, 4);
/// `_IOR(0xD7, 2, __u32)`
#[allow(dead_code)]
pub const IOC_GET_EXPORT_CLASS: libc::c_ulong = ior(2, 4);
/// `_IOW(0xD7, 3, struct dtfs_srv_checkpoint_req)` (16 bytes)
pub const IOC_CHECKPOINT: libc::c_ulong = iow(3, 16);
/// `_IOW(0xD7, 4, struct dtfs_srv_export_ack)` (8 bytes)
pub const IOC_EXPORT_ACK: libc::c_ulong = iow(4, 8);
/// `_IOW(0xD7, 5, struct dtfs_srv_chunk_req)` (56 bytes)
pub const IOC_CHUNK_READ: libc::c_ulong = iow(5, 56);
/// `_IOW(0xD7, 6, struct dtfs_srv_chunk_ack)` (44 bytes)
pub const IOC_CHUNK_ACK: libc::c_ulong = iow(6, 44);

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CheckpointReq {
    generation: u64,
    flags: u32,
    reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct ExportAck {
    seq: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct ChunkReq {
    cid: u64,
    digest: [u8; 32],
    offset: u64,
    len: u32,
    flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct ChunkAck {
    digest: [u8; 32],
    bucket_index: u32,
    status: i32,
    reserved: u32,
}

/// Parsed export frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    pub class: u32,
    pub seq: u64,
    pub payload: Vec<u8>,
}

/// Split one device read buffer into its frame and payload. Strict: the
/// declared length must cover the whole buffer exactly.
pub fn parse_frame(bytes: &[u8]) -> Result<Frame> {
    if bytes.len() < FRAME_BYTES {
        return Err(Error::new(libc::EINVAL, "export frame shorter than its header"));
    }
    let len = u32::from_ne_bytes(bytes[0..4].try_into().expect("fixed")) as usize;
    let class = u32::from_ne_bytes(bytes[4..8].try_into().expect("fixed"));
    let seq = u64::from_ne_bytes(bytes[8..16].try_into().expect("fixed"));
    if bytes.len() != FRAME_BYTES + len {
        return Err(Error::new(
            libc::EINVAL,
            format!(
                "export frame length {len} does not match {} payload bytes",
                bytes.len().saturating_sub(FRAME_BYTES)
            ),
        ));
    }
    Ok(Frame {
        class,
        seq,
        payload: bytes[FRAME_BYTES..].to_vec(),
    })
}

/// Live resource counters of one [`Device`]. Shared with the exporter's
/// status/metrics observer through [`Device::stats_handle`].
#[derive(Default)]
pub struct DeviceStats {
    idle_reads: AtomicU64,
    backpressure_reads: AtomicU64,
    eof_reads: AtomicU64,
    short_frames: AtomicU64,
    oversize_frames: AtomicU64,
    content_reads: AtomicU64,
    content_bytes: AtomicU64,
    content_missing: AtomicU64,
    content_errors: AtomicU64,
}

/// Point-in-time copy of [`DeviceStats`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeviceStatsSnapshot {
    pub idle_reads: u64,
    pub backpressure_reads: u64,
    pub eof_reads: u64,
    pub short_frames: u64,
    pub oversize_frames: u64,
    pub content_reads: u64,
    pub content_bytes: u64,
    pub content_missing: u64,
    pub content_errors: u64,
}

impl DeviceStats {
    pub fn snapshot(&self) -> DeviceStatsSnapshot {
        DeviceStatsSnapshot {
            idle_reads: self.idle_reads.load(Ordering::Relaxed),
            backpressure_reads: self.backpressure_reads.load(Ordering::Relaxed),
            eof_reads: self.eof_reads.load(Ordering::Relaxed),
            short_frames: self.short_frames.load(Ordering::Relaxed),
            oversize_frames: self.oversize_frames.load(Ordering::Relaxed),
            content_reads: self.content_reads.load(Ordering::Relaxed),
            content_bytes: self.content_bytes.load(Ordering::Relaxed),
            content_missing: self.content_missing.load(Ordering::Relaxed),
            content_errors: self.content_errors.load(Ordering::Relaxed),
        }
    }
}

impl DeviceStatsSnapshot {
    pub fn status_json(&self) -> serde_json::Value {
        serde_json::json!({
            "idle_reads": self.idle_reads,
            "backpressure_reads": self.backpressure_reads,
            "eof_reads": self.eof_reads,
            "short_frames": self.short_frames,
            "oversize_frames": self.oversize_frames,
            "content_reads": self.content_reads,
            "content_bytes": self.content_bytes,
            "content_missing": self.content_missing,
            "content_errors": self.content_errors,
        })
    }

    pub fn metrics_text(&self, out: &mut String) {
        use std::fmt::Write as _;
        let _ = writeln!(out, "dtfs_kep_device_idle_reads_total {}", self.idle_reads);
        let _ = writeln!(
            out,
            "dtfs_kep_device_backpressure_reads_total {}",
            self.backpressure_reads
        );
        let _ = writeln!(out, "dtfs_kep_device_eof_reads_total {}", self.eof_reads);
        let _ = writeln!(out, "dtfs_kep_device_short_frames_total {}", self.short_frames);
        let _ = writeln!(
            out,
            "dtfs_kep_device_oversize_frames_total {}",
            self.oversize_frames
        );
        let _ = writeln!(out, "dtfs_kep_device_content_reads_total {}", self.content_reads);
        let _ = writeln!(
            out,
            "dtfs_kep_device_content_read_bytes_total {}",
            self.content_bytes
        );
        let _ = writeln!(
            out,
            "dtfs_kep_device_content_missing_total {}",
            self.content_missing
        );
        let _ = writeln!(
            out,
            "dtfs_kep_device_content_errors_total {}",
            self.content_errors
        );
    }
}

pub struct Device {
    file: std::fs::File,
    /// Optional device node path (`/dev/dtfs_srv`) used to seamlessly reopen
    /// the successor slot after an A13 hot-upgrade handover (`ENODEV`).
    path: Option<String>,
    /// Export class currently selected on the device file (bookkeeping; the
    /// kernel switch is performed by `IOC_CHECKPOINT`, `IOC_CHUNK_READ` and
    /// `IOC_SET_EXPORT_CLASS`).
    class: u32,
    /// Hard upper bound for one content read (extent length), clamped to
    /// [`KERNEL_CONTENT_MAX`]; oversized requests fail locally.
    max_content: u64,
    stats: Arc<DeviceStats>,
}

impl Device {
    #[allow(dead_code)] // retained API; the binary opens with an explicit content bound
    pub fn open(path: &str) -> Result<Self> {
        Self::open_with(path, KERNEL_CONTENT_MAX)
    }

    pub fn open_with(path: &str, max_content: u64) -> Result<Self> {
        if max_content == 0 || max_content > KERNEL_CONTENT_MAX {
            return Err(Error::new(
                libc::EINVAL,
                format!(
                    "content bound {max_content} is outside 1..={KERNEL_CONTENT_MAX} \
                     (the kernel export payload cap)"
                ),
            ));
        }
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map_err(|error| {
                Error::new(
                    error.raw_os_error().unwrap_or(libc::EIO),
                    format!("cannot open {path}: {error}"),
                )
            })?;
        Ok(Self {
            file,
            path: Some(path.to_owned()),
            class: 0,
            max_content,
            stats: Arc::new(DeviceStats::default()),
        })
    }

    /// Shared counter handle for the status/metrics observer.
    pub fn stats_handle(&self) -> Arc<DeviceStats> {
        self.stats.clone()
    }

    #[cfg(test)]
    pub fn from_file(file: std::fs::File, max_content: u64) -> Self {
        Self {
            file,
            path: None,
            class: CLASS_CHECKPOINT,
            max_content,
            stats: Arc::new(DeviceStats::default()),
        }
    }

    fn reopen_after_handover(&mut self) -> Result<()> {
        let Some(ref path) = self.path else {
            return Err(Error::new(libc::ENODEV, "export device detached"));
        };
        let mut last_err = None;
        for _ in 0..40 {
            match std::fs::OpenOptions::new().read(true).write(true).open(path) {
                Ok(new_file) => {
                    self.file = new_file;
                    self.class = 0;
                    return Ok(());
                }
                Err(error) => {
                    last_err = Some(error);
                    std::thread::sleep(std::time::Duration::from_millis(25));
                }
            }
        }
        let error = last_err.expect("at least one reopen attempt");
        Err(Error::new(
            error.raw_os_error().unwrap_or(libc::ENODEV),
            format!("cannot reopen {path} after handover: {error}"),
        ))
    }

    fn ioctl(&self, request: libc::c_ulong, arg: *mut libc::c_void) -> Result<()> {
        // SAFETY: `arg` points at a live `#[repr(C)]` request struct sized to
        // match the frozen ioctl encoding for the duration of the call.
        let rc = unsafe { libc::ioctl(self.file.as_raw_fd(), request, arg) };
        if rc < 0 {
            let error = std::io::Error::last_os_error();
            return Err(Error::new(
                error.raw_os_error().unwrap_or(libc::EIO),
                format!("ioctl {request:#x} failed: {error}"),
            ));
        }
        Ok(())
    }

    pub fn set_class(&mut self, class: u32) -> Result<()> {
        let mut value = class;
        self.ioctl(
            IOC_SET_EXPORT_CLASS,
            &mut value as *mut u32 as *mut libc::c_void,
        )?;
        self.class = class;
        Ok(())
    }

    /// Start a baseline (`IOC_CHECKPOINT` with `generation=0`, BASELINE).
    pub fn checkpoint_baseline(&mut self) -> Result<()> {
        let mut request = CheckpointReq {
            generation: 0,
            flags: CHECKPOINT_BASELINE,
            reserved: 0,
        };
        self.ioctl(
            IOC_CHECKPOINT,
            &mut request as *mut CheckpointReq as *mut libc::c_void,
        )?;
        self.class = CLASS_CHECKPOINT;
        Ok(())
    }

    /// Resume from a consumed export sequence (kernel answers `-ENODATA`
    /// when the cursor fell out of the retained window).
    #[allow(dead_code)]
    pub fn checkpoint_resume(&mut self, generation: u64) -> Result<()> {
        let mut request = CheckpointReq {
            generation,
            flags: CHECKPOINT_RESUME,
            reserved: 0,
        };
        self.ioctl(
            IOC_CHECKPOINT,
            &mut request as *mut CheckpointReq as *mut libc::c_void,
        )?;
        self.class = CLASS_CHECKPOINT;
        Ok(())
    }

    fn read_raw(&mut self, cap: usize) -> Result<Vec<u8>> {
        let mut buffer = vec![0u8; cap];
        loop {
            // SAFETY: the buffer is valid for `cap` bytes.
            let got = unsafe {
                libc::read(
                    self.file.as_raw_fd(),
                    buffer.as_mut_ptr() as *mut libc::c_void,
                    cap,
                )
            };
            if got >= 0 {
                buffer.truncate(got as usize);
                return Ok(buffer);
            }
            let error = std::io::Error::last_os_error();
            match error.raw_os_error() {
                Some(libc::EINTR) => continue,
                Some(code) => {
                    return Err(Error::new(
                        code,
                        format!("export read failed: {error}"),
                    ))
                }
                None => return Err(Error::new(libc::EIO, "export read failed")),
            }
        }
    }

    fn read_record_frame(&mut self) -> Result<Frame> {
        let cap = FRAME_BYTES + KEP_HDR_BYTES + KEP_BODY_MAX;
        let bytes = self.read_raw(cap)?;
        if bytes.is_empty() {
            self.stats.eof_reads.fetch_add(1, Ordering::Relaxed);
            return Err(Error::new(
                libc::EIO,
                "export device returned an empty read (0 bytes); the checkpoint stream ended",
            ));
        }
        let frame = match parse_record_frame(&bytes, cap) {
            Ok(frame) => frame,
            Err(error) => {
                match error.code {
                    libc::EMSGSIZE => self.stats.oversize_frames.fetch_add(1, Ordering::Relaxed),
                    libc::EIO => self.stats.short_frames.fetch_add(1, Ordering::Relaxed),
                    _ => 0,
                };
                return Err(error);
            }
        };
        if frame.class != CLASS_CHECKPOINT {
            return Err(Error::new(
                libc::EIO,
                format!("checkpoint read returned export class {}", frame.class),
            ));
        }
        Ok(frame)
    }
}

/// Validate one complete checkpoint read against the frozen frame layout and
/// the consumer's record bound. Pure so the truncation diagnostics are
/// unit-testable without a device. (The export-class check lives in the
/// caller: it is a dispatch error, not a truncation.)
fn parse_record_frame(bytes: &[u8], cap: usize) -> Result<Frame> {
    let frame = match parse_frame(bytes) {
        Ok(frame) => frame,
        Err(error) => return Err(diagnose_frame_error(bytes, cap, error)),
    };
    if frame.payload.len() > KEP_HDR_BYTES + KEP_BODY_MAX {
        return Err(Error::new(
            libc::EMSGSIZE,
            format!(
                "export record frame payload {} exceeds the {}-byte consumer bound; \
                 refusing to parse a truncated record",
                frame.payload.len(),
                KEP_HDR_BYTES + KEP_BODY_MAX
            ),
        ));
    }
    Ok(frame)
}

/// Turn a frame-parse failure into a bounded diagnosis: an oversize record
/// (`EMSGSIZE`) or a short device write (`EIO`), never a silent truncation.
fn diagnose_frame_error(bytes: &[u8], cap: usize, error: Error) -> Error {
    if bytes.len() >= cap && bytes.len() >= FRAME_BYTES {
        let declared = u32::from_ne_bytes(bytes[0..4].try_into().expect("fixed")) as usize;
        if FRAME_BYTES + declared > cap {
            return Error::new(
                libc::EMSGSIZE,
                format!(
                    "export record frame declares {declared} payload bytes, exceeding the \
                     {}-byte consumer buffer (KEP body max {KEP_BODY_MAX}); refusing to parse \
                     a truncated record",
                    cap - FRAME_BYTES
                ),
            );
        }
        return Error::new(
            libc::EIO,
            format!(
                "short export read: the device filled the {cap}-byte buffer but the frame did \
                 not parse ({error})"
            ),
        );
    }
    error
}

impl ContentSource for Device {
    fn read_content(&mut self, cid: u64, digest: &[u8; 32], len: u64) -> Result<Vec<u8>> {
        if len == 0 || len > self.max_content {
            return Err(Error::new(
                libc::EINVAL,
                format!(
                    "content length {len} is outside the exporter bound (1..={}); the kernel \
                     export payload cap is {KERNEL_CONTENT_MAX}",
                    self.max_content
                ),
            ));
        }
        let mut request = ChunkReq {
            cid,
            digest: *digest,
            offset: 0,
            len: len as u32,
            flags: 0,
        };
        // Staging failure keeps the stream class untouched.
        self.ioctl(
            IOC_CHUNK_READ,
            &mut request as *mut ChunkReq as *mut libc::c_void,
        )?;
        self.class = CLASS_CONTENT;
        let read = self.read_raw(FRAME_BYTES + len as usize).and_then(|bytes| {
            let frame = parse_frame(&bytes)?;
            if frame.class != CLASS_CONTENT {
                return Err(Error::new(
                    libc::EIO,
                    format!("content read returned export class {}", frame.class),
                ));
            }
            if frame.payload.len() as u64 != len {
                return Err(Error::new(
                    libc::EIO,
                    format!(
                        "content read returned {} bytes, staged {len}",
                        frame.payload.len()
                    ),
                ));
            }
            Ok(frame.payload)
        });
        match &read {
            Ok(bytes) => {
                self.stats.content_reads.fetch_add(1, Ordering::Relaxed);
                self.stats
                    .content_bytes
                    .fetch_add(bytes.len() as u64, Ordering::Relaxed);
            }
            Err(error) if error.code == libc::ENODATA => {
                self.stats.content_missing.fetch_add(1, Ordering::Relaxed);
            }
            Err(_) => {
                self.stats.content_errors.fetch_add(1, Ordering::Relaxed);
            }
        }
        // Every content read switches the file to CONTENT; restore the
        // record-stream class even when the read failed.
        if let Err(error) = self.set_class(CLASS_CHECKPOINT) {
            if read.is_ok() {
                return Err(error);
            }
        }
        read
    }

    fn acknowledge(&mut self, digest: &[u8; 32], status: i32) -> Result<()> {
        let mut request = ChunkAck {
            digest: *digest,
            bucket_index: 0,
            status,
            reserved: 0,
        };
        self.ioctl(
            IOC_CHUNK_ACK,
            &mut request as *mut ChunkAck as *mut libc::c_void,
        )
    }
}

/// Retryable read errnos of the checkpoint stream: `EAGAIN` is the device's
/// "idle right now" answer and `EBUSY` is transient kernel backpressure
/// (record buffer budget/in-flight bounds). Both back off as
/// [`StreamStep::Idle`]; everything else (including `-ENODATA`, which the
/// export loop turns into a baseline re-request) is reported as-is.
pub fn is_retryable_read_errno(code: i32) -> bool {
    matches!(code, libc::EAGAIN | libc::EBUSY)
}

impl ExportSource for Device {
    fn next_step(&mut self) -> Result<StreamStep> {
        match self.read_record_frame() {
            Ok(frame) => Ok(StreamStep::Record(frame.payload)),
            Err(error) if is_retryable_read_errno(error.code) => {
                if error.code == libc::EBUSY {
                    self.stats.backpressure_reads.fetch_add(1, Ordering::Relaxed);
                } else {
                    self.stats.idle_reads.fetch_add(1, Ordering::Relaxed);
                }
                Ok(StreamStep::Idle)
            }
            Err(error)
                if matches!(error.code, libc::ENODEV | libc::EBADF | libc::ENXIO)
                    && self.path.is_some() =>
            {
                self.reopen_after_handover()?;
                Err(Error::new(
                    libc::ENODATA,
                    "export device switched across handover; baseline required",
                ))
            }
            Err(error) => Err(error),
        }
    }

    fn ack_cursor(&mut self, seq: u64) -> Result<()> {
        let mut request = ExportAck { seq };
        match self.ioctl(
            IOC_EXPORT_ACK,
            &mut request as *mut ExportAck as *mut libc::c_void,
        ) {
            Ok(()) => Ok(()),
            Err(error)
                if matches!(error.code, libc::ENODEV | libc::EBADF | libc::ENXIO)
                    && self.path.is_some() =>
            {
                let _ = self.reopen_after_handover();
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    fn request_baseline(&mut self) -> Result<()> {
        self.checkpoint_baseline()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(class: u32, seq: u64, payload: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&(payload.len() as u32).to_ne_bytes());
        bytes.extend_from_slice(&class.to_ne_bytes());
        bytes.extend_from_slice(&seq.to_ne_bytes());
        bytes.extend_from_slice(payload);
        bytes
    }

    #[test]
    fn ioctl_numbers_match_the_frozen_freeze_encoding() {
        // _IOW/_IOR generic encoding on every Linux arch this binary ships
        // for (x86_64, aarch64): dir<<30 | size<<16 | type<<8 | nr.
        assert_eq!(IOC_SET_EXPORT_CLASS, 0x4004_D701);
        assert_eq!(IOC_GET_EXPORT_CLASS, 0x8004_D702);
        assert_eq!(IOC_CHECKPOINT, 0x4010_D703);
        assert_eq!(IOC_EXPORT_ACK, 0x4008_D704);
        assert_eq!(IOC_CHUNK_READ, 0x4038_D705);
        assert_eq!(IOC_CHUNK_ACK, 0x402C_D706);
        assert_eq!(std::mem::size_of::<CheckpointReq>(), 16);
        assert_eq!(std::mem::size_of::<ExportAck>(), 8);
        assert_eq!(std::mem::size_of::<ChunkReq>(), 56);
        assert_eq!(std::mem::size_of::<ChunkAck>(), 44);
    }

    #[test]
    fn frames_roundtrip_and_reject_length_or_class_tampering() {
        let bytes = frame(CLASS_CHECKPOINT, 9, b"record");
        let parsed = parse_frame(&bytes).unwrap();
        assert_eq!(parsed.class, CLASS_CHECKPOINT);
        assert_eq!(parsed.seq, 9);
        assert_eq!(parsed.payload, b"record");
        let mut bad = bytes.clone();
        bad[0] ^= 1;
        assert_eq!(parse_frame(&bad).unwrap_err().code, libc::EINVAL);
        assert_eq!(parse_frame(&bytes[..10]).unwrap_err().code, libc::EINVAL);
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert_eq!(parse_frame(&trailing).unwrap_err().code, libc::EINVAL);
    }

    /// A nonblocking pipe is the closest fixture to the char-device read
    /// shape ("one read returns what is available, `EAGAIN` when idle") that
    /// needs no kernel module.
    fn pipe_device() -> (Device, std::fs::File) {
        use std::os::unix::io::FromRawFd;
        let mut fds = [0i32; 2];
        let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) };
        assert_eq!(rc, 0, "pipe2 failed");
        // SAFETY: the fds are freshly created and owned here.
        let read_end = unsafe { std::fs::File::from_raw_fd(fds[0]) };
        let write_end = unsafe { std::fs::File::from_raw_fd(fds[1]) };
        (Device::from_file(read_end, KERNEL_CONTENT_MAX), write_end)
    }

    #[test]
    fn pipe_reads_are_framed_idle_is_retryable_and_truncation_is_bounded() {
        use std::io::Write as _;
        let (mut device, mut writer) = pipe_device();

        // No data yet: EAGAIN becomes Idle (retryable), counted.
        assert_eq!(device.next_step().unwrap(), StreamStep::Idle);
        assert_eq!(device.stats_handle().snapshot().idle_reads, 1);

        // A complete frame is returned verbatim.
        writer
            .write_all(&frame(CLASS_CHECKPOINT, 1, b"payload"))
            .unwrap();
        match device.next_step().unwrap() {
            StreamStep::Record(bytes) => assert_eq!(bytes, b"payload"),
            other => panic!("unexpected step {other:?}"),
        }

        // A short frame (header declares more payload than delivered) is a
        // bounded EINVAL, not a truncated record handed to the parser.
        let mut short = Vec::new();
        short.extend_from_slice(&10u32.to_ne_bytes());
        short.extend_from_slice(&CLASS_CHECKPOINT.to_ne_bytes());
        short.extend_from_slice(&2u64.to_ne_bytes());
        short.extend_from_slice(b"four");
        writer.write_all(&short).unwrap();
        let error = device.next_step().unwrap_err();
        assert_eq!(error.code, libc::EINVAL);
        assert!(error.message.contains("does not match"));

        // A content-class frame on the checkpoint path is refused.
        writer
            .write_all(&frame(CLASS_CONTENT, 3, b"chunk"))
            .unwrap();
        let error = device.next_step().unwrap_err();
        assert_eq!(error.code, libc::EIO);
        assert!(error.message.contains("export class 4"));

        // End of the stream (writer gone) is a bounded EIO, counted.
        drop(writer);
        let error = device.next_step().unwrap_err();
        assert_eq!(error.code, libc::EIO);
        assert!(error.message.contains("empty read"));
        assert_eq!(device.stats_handle().snapshot().eof_reads, 1);
    }

    #[test]
    fn oversize_record_diagnosis_is_emsgsize_not_a_parse() {
        // The device filled the whole consumer buffer and the declared frame
        // length cannot fit: this must be an explicit bound error.
        let cap = FRAME_BYTES + KEP_HDR_BYTES + KEP_BODY_MAX;
        let mut saturated = vec![0u8; cap];
        let declared = cap; // 16 + declared > cap
        saturated[0..4].copy_from_slice(&(declared as u32).to_ne_bytes());
        saturated[4..8].copy_from_slice(&CLASS_CHECKPOINT.to_ne_bytes());
        let error = parse_record_frame(&saturated, cap).unwrap_err();
        assert_eq!(error.code, libc::EMSGSIZE);
        assert!(error.message.contains("refusing to parse a truncated record"));

        // A saturated buffer whose declared length *does* fit is a short
        // device write.
        let mut short = vec![0u8; cap];
        let declared = cap - FRAME_BYTES - 1;
        short[0..4].copy_from_slice(&(declared as u32).to_ne_bytes());
        short[4..8].copy_from_slice(&CLASS_CHECKPOINT.to_ne_bytes());
        let error = parse_record_frame(&short, cap).unwrap_err();
        assert_eq!(error.code, libc::EIO);
        assert!(error.message.contains("short export read"));
    }

    #[test]
    fn content_bound_is_local_and_kernel_capped() {
        let (mut device, _writer) = pipe_device();
        let error = device
            .read_content(1, &[0x11; 32], KERNEL_CONTENT_MAX + 1)
            .unwrap_err();
        assert_eq!(error.code, libc::EINVAL);
        assert!(error.message.contains("exporter bound"));
        assert!(Device::open_with("/nonexistent-dtfs-device", KERNEL_CONTENT_MAX + 1).is_err());
        assert!(Device::open_with("/nonexistent-dtfs-device", 0).is_err());
        assert_eq!(
            Device::open_with("/nonexistent-dtfs-device", KERNEL_CONTENT_MAX)
                .err()
                .expect("open must fail")
                .code,
            libc::ENOENT
        );
        assert!(is_retryable_read_errno(libc::EAGAIN));
        assert!(is_retryable_read_errno(libc::EBUSY));
        assert!(!is_retryable_read_errno(libc::ENODATA));
        assert!(!is_retryable_read_errno(libc::EIO));
        assert!(!is_retryable_read_errno(libc::EMSGSIZE));
    }
}
