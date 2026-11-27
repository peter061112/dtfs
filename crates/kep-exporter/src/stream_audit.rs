//! Consumer-side audit of the KEP v1 export stream (fail-closed).
//!
//! No wire change: this module only validates what the kernel already emits
//! (frozen layout in `kernel/srv/dtfs_srv_export.h`) and renders the
//! observations into the exporter's status/metrics so gate consumers
//! (A13-C4 `s3.generation-advance`, B11-adjacent readers) can follow the
//! stream without scraping logs.
//!
//! Guarantees added here (all bounded errors, never a silent skip):
//! - a record whose declared body exceeds the frozen `KEP_BODY_MAX`, or whose
//!   payload length disagrees with the bytes actually delivered, is a
//!   terminal `EMSGSIZE`/`EINVAL` — the consumer never parses a truncated
//!   record as if it were complete;
//! - `seq` must advance by exactly one inside one kernel export lineage
//!   (`EPOCH.aux`, the A13 continuity id). A duplicate, reordered or skipped
//!   sequence is a terminal `EIO`: the consumer refuses a stream that lost
//!   records instead of publishing a silently truncated namespace. The check
//!   restarts only when an `EPOCH` record announces a new lineage (module
//!   reload), which is the one legitimate sequence restart;
//! - 64-bit inos and per-inode generations are carried as `u64` big-endian
//!   (the same identity the client's `FILEID_INO64_GEN` handles encode); the
//!   audit reads them untruncated and tracks the generation-advance hooks
//!   (`CUT`/`BASELINE_END` body generations and the kernel export epoch id);
//! - resource accounting: record/content byte counters, per-type counters,
//!   errno-class counters for content reads, and ack/baseline counters are
//!   exposed as JSON (`status_json`) and Prometheus text (`metrics_text`).
use dtfs_core::kep::publish::{ContentSource, ExportSource, StreamStep};
use dtfs_core::kep::record::{
    KEP_BODY_MAX, KEP_HDR_BYTES, TYPE_BASELINE_END, TYPE_CUT, TYPE_DIRENT_ADD, TYPE_DIRENT_DEL,
    TYPE_EPOCH, TYPE_ERROR, TYPE_EXTENT, TYPE_NODE, TYPE_NODE_CONT, TYPE_SNAP, TYPE_TOMBSTONE,
};
use dtfs_core::{Error, Result};
use std::sync::{Arc, Mutex, MutexGuard};

/// Name of one frozen KEP record type (unknown numbers are reported, and the
/// strict decoder in `dtfs_core::kep::record` rejects them right after).
pub fn type_name(kind: u16) -> &'static str {
    match kind {
        TYPE_EPOCH => "epoch",
        TYPE_NODE => "node",
        TYPE_NODE_CONT => "node_cont",
        TYPE_DIRENT_ADD => "dirent_add",
        TYPE_DIRENT_DEL => "dirent_del",
        TYPE_EXTENT => "extent",
        TYPE_TOMBSTONE => "tombstone",
        TYPE_SNAP => "snap",
        TYPE_CUT => "cut",
        TYPE_BASELINE_END => "baseline_end",
        TYPE_ERROR => "error",
        _ => "unknown",
    }
}

/// Cheap structural view of one KEP record: enough to validate framing and
/// the stream cursor before the strict decoder runs, without re-implementing
/// body decoding (CRC/type/flag validation stays in `dtfs_core`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordPeek {
    pub kind: u16,
    pub type_name: &'static str,
    /// `dtfs_kep_hdr.flags` (interpretation stays with the strict decoder).
    pub flags: u32,
    /// Global export sequence (reader cursor unit).
    pub seq: u64,
    /// `ns_gen` at capture time (advisory, per the frozen header docs).
    pub generation: u64,
    /// Subject inode; a full 64-bit identity (never truncated to 32 bits).
    pub ino: u64,
    /// Type-specific header word; for `EPOCH` this is the kernel export
    /// epoch id (A13 continuity lineage).
    pub aux: u64,
    pub body_len: usize,
    /// `CUT`/`BASELINE_END` body generation — the cut watermark the publisher
    /// advances, distinct from the advisory header `ns_gen`.
    pub body_generation: Option<u64>,
    /// `BASELINE_END.next_ino` when present.
    pub next_ino: Option<u64>,
}

fn be16(bytes: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([bytes[at], bytes[at + 1]])
}

fn be32(bytes: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

fn be64(bytes: &[u8], at: usize) -> u64 {
    u64::from_be_bytes(bytes[at..at + 8].try_into().expect("fixed slice"))
}

/// Validate the frozen KEP framing of one record and extract the header
/// fields the stream cursor needs. Bounded errors: an oversize body is
/// `EMSGSIZE`, a payload-length disagreement is `EINVAL` (both terminal).
pub fn peek_record(bytes: &[u8]) -> Result<RecordPeek> {
    if bytes.len() < KEP_HDR_BYTES {
        return Err(Error::new(
            libc::EINVAL,
            format!(
                "KEP record {} bytes is shorter than its {KEP_HDR_BYTES}-byte header",
                bytes.len()
            ),
        ));
    }
    let kind = be16(bytes, 0);
    let flags = be32(bytes, 4);
    let body_len = be32(bytes, 8) as usize;
    if body_len > KEP_BODY_MAX {
        return Err(Error::new(
            libc::EMSGSIZE,
            format!(
                "KEP {} record body {body_len} exceeds the frozen {KEP_BODY_MAX}-byte bound; \
                 refusing to parse a truncated record",
                type_name(kind)
            ),
        ));
    }
    if bytes.len() != KEP_HDR_BYTES + body_len {
        return Err(Error::new(
            libc::EINVAL,
            format!(
                "KEP {} record declares a {body_len}-byte body but carries {} bytes",
                type_name(kind),
                bytes.len().saturating_sub(KEP_HDR_BYTES)
            ),
        ));
    }
    let body = &bytes[KEP_HDR_BYTES..];
    let mut body_generation = None;
    let mut next_ino = None;
    match kind {
        TYPE_CUT => {
            if body.len() >= 8 {
                body_generation = Some(be64(body, 0));
            }
        }
        TYPE_BASELINE_END => {
            if body.len() >= 16 {
                body_generation = Some(be64(body, 0));
                next_ino = Some(be64(body, 8));
            }
        }
        _ => {}
    }
    Ok(RecordPeek {
        kind,
        type_name: type_name(kind),
        flags,
        seq: be64(bytes, 12),
        generation: be64(bytes, 20),
        ino: be64(bytes, 28),
        aux: be64(bytes, 36),
        body_len,
        body_generation,
        next_ino,
    })
}

/// Running audit state of one export stream. One instance per exporter
/// process; `observe` is called once per consumed record.
#[derive(Default)]
pub struct StreamAudit {
    records: u64,
    bytes: u64,
    by_type: [u64; 16],
    unknown_types: u64,
    first_seq: u64,
    last_seq: u64,
    has_seq: bool,
    last_generation: u64,
    last_cut_generation: u64,
    last_cut_seq: u64,
    baseline_end_generation: u64,
    /// Last `EPOCH.aux` observed (kernel export epoch id; `None` until the
    /// first EPOCH record).
    lineage: Option<u64>,
    epoch_records: u64,
    lineage_changes: u64,
    ack_batches: u64,
    acked_seq: u64,
    baseline_requests: u64,
    idle_steps: u64,
    end_steps: u64,
    stream_errors: u64,
    last_stream_error: i32,
    content_reads: u64,
    content_bytes: u64,
    content_missing: u64,
    content_busy: u64,
    content_other_failures: u64,
    content_acks_failed: u64,
    integrity_failed: bool,
}

impl StreamAudit {
    /// Consume one record envelope: validate framing, enforce the sequence
    /// contract and update the generation/accounting watermarks.
    pub fn observe(&mut self, bytes: &[u8]) -> Result<RecordPeek> {
        let peek = peek_record(bytes)?;
        self.records = self.records.saturating_add(1);
        self.bytes = self.bytes.saturating_add(bytes.len() as u64);
        let kind_index = peek.kind as usize;
        if peek.kind <= TYPE_ERROR {
            self.by_type[kind_index] += 1;
        } else {
            self.unknown_types += 1;
        }
        // A new EPOCH lineage (module reload) is the only legitimate reason
        // for `seq` to restart; within one lineage the kernel allocates one
        // sequence number per emitted record (`dts_kep_finish`), so any
        // regression or hole proves records were lost.
        let mut new_lineage = false;
        if peek.kind == TYPE_EPOCH {
            self.epoch_records = self.epoch_records.saturating_add(1);
            if self.lineage != Some(peek.aux) {
                if self.lineage.is_some() {
                    self.lineage_changes = self.lineage_changes.saturating_add(1);
                }
                self.lineage = Some(peek.aux);
                new_lineage = true;
            }
        }
        if !new_lineage && self.has_seq {
            if peek.seq <= self.last_seq {
                return Err(Error::new(
                    libc::EIO,
                    format!(
                        "KEP export seq {} did not advance past {} (duplicate or reordered \
                         record); refusing the stream",
                        peek.seq, self.last_seq
                    ),
                ));
            }
            // A fresh baseline (`TYPE_EPOCH`) within the same lineage (for
            // example after queue-overflow `-ENODATA` or H2 degraded handover)
            // legitimately starts above any unconsumed pre-baseline records.
            if peek.kind != TYPE_EPOCH && peek.seq != self.last_seq + 1 {
                return Err(Error::new(
                    libc::EIO,
                    format!(
                        "KEP export stream skipped {} record(s) between seq {} and {}; \
                         refusing a truncated stream",
                        peek.seq - self.last_seq - 1,
                        self.last_seq,
                        peek.seq
                    ),
                ));
            }
        }
        if !self.has_seq {
            self.first_seq = peek.seq;
            self.has_seq = true;
        }
        self.last_seq = peek.seq;
        self.last_generation = self.last_generation.max(peek.generation);
        match peek.kind {
            TYPE_CUT => {
                if let Some(generation) = peek.body_generation {
                    // The cut watermark is the publisher's advance hook.
                    self.last_cut_generation = generation;
                    self.last_cut_seq = peek.seq;
                }
            }
            TYPE_BASELINE_END => {
                if let Some(generation) = peek.body_generation {
                    self.baseline_end_generation = generation;
                }
            }
            _ => {}
        }
        Ok(peek)
    }

    pub fn note_idle(&mut self) {
        self.idle_steps = self.idle_steps.saturating_add(1);
    }

    pub fn note_end(&mut self) {
        self.end_steps = self.end_steps.saturating_add(1);
    }

    /// Record an error surfaced by the stream source (before it terminates
    /// the loop or is turned into a baseline re-request by the caller).
    pub fn note_stream_error(&mut self, error: &Error) {
        self.stream_errors = self.stream_errors.saturating_add(1);
        self.last_stream_error = error.code;
    }

    pub fn note_ack_batch(&mut self, seq: u64) {
        self.ack_batches = self.ack_batches.saturating_add(1);
        self.acked_seq = self.acked_seq.max(seq);
    }

    pub fn note_baseline_request(&mut self) {
        self.baseline_requests = self.baseline_requests.saturating_add(1);
    }

    pub fn note_content_read(&mut self, bytes: usize) {
        self.content_reads = self.content_reads.saturating_add(1);
        self.content_bytes = self.content_bytes.saturating_add(bytes as u64);
    }

    /// Content-source failure accounting by errno class (`ENODATA` = the cut
    /// lost its chunk, `EBUSY` = in-flight/backpressure, anything else is a
    /// hard failure).
    pub fn note_content_error(&mut self, code: i32) {
        match code {
            libc::ENODATA => self.content_missing = self.content_missing.saturating_add(1),
            libc::EBUSY | libc::EAGAIN => self.content_busy = self.content_busy.saturating_add(1),
            _ => self.content_other_failures = self.content_other_failures.saturating_add(1),
        }
    }

    pub fn note_content_ack_error(&mut self) {
        self.content_acks_failed = self.content_acks_failed.saturating_add(1);
    }

    /// The exporter terminated on an error: report `integrity: failed` from
    /// now on so a status reader cannot mistake a dead stream for a live one.
    pub fn mark_failed(&mut self) {
        self.integrity_failed = true;
    }

    pub fn kernel_export_epoch(&self) -> Option<u64> {
        self.lineage
    }

    #[allow(dead_code)] // asserted by the stream-audit unit tests
    pub fn last_seq(&self) -> u64 {
        self.last_seq
    }

    pub fn last_cut_generation(&self) -> u64 {
        self.last_cut_generation
    }

    pub fn status_json(&self) -> serde_json::Value {
        let mut by_type = serde_json::Map::new();
        for (kind, count) in self.by_type.iter().enumerate() {
            if *count > 0 {
                by_type.insert(type_name(kind as u16).to_string(), serde_json::json!(count));
            }
        }
        if self.unknown_types > 0 {
            by_type.insert("unknown".to_string(), serde_json::json!(self.unknown_types));
        }
        serde_json::json!({
            "records_total": self.records,
            "bytes_total": self.bytes,
            "by_type": serde_json::Value::Object(by_type),
            "seq": {
                "first": self.first_seq,
                "last": self.last_seq,
                "observed": self.has_seq,
            },
            "generation": {
                "last_seen": self.last_generation,
                "last_cut": self.last_cut_generation,
                "last_cut_seq": self.last_cut_seq,
                "baseline_end": self.baseline_end_generation,
            },
            "kernel_export_epoch": self.lineage,
            "epoch_records": self.epoch_records,
            "lineage_changes": self.lineage_changes,
            "ack_batches": self.ack_batches,
            "acked_seq": self.acked_seq,
            "baseline_requests": self.baseline_requests,
            "idle_steps": self.idle_steps,
            "end_steps": self.end_steps,
            "stream_errors": self.stream_errors,
            "last_stream_error": self.last_stream_error,
            "content": {
                "reads": self.content_reads,
                "bytes": self.content_bytes,
                "missing": self.content_missing,
                "busy": self.content_busy,
                "failures": self.content_other_failures,
                "acks_failed": self.content_acks_failed,
            },
            "integrity": if self.integrity_failed { "failed" } else { "ok" },
        })
    }

    pub fn metrics_text(&self, out: &mut String) {
        use std::fmt::Write as _;
        let _ = writeln!(out, "dtfs_kep_stream_records_total {}", self.records);
        let _ = writeln!(out, "dtfs_kep_stream_bytes_total {}", self.bytes);
        let _ = writeln!(out, "dtfs_kep_stream_seq_last {}", self.last_seq);
        let _ = writeln!(out, "dtfs_kep_stream_last_generation {}", self.last_generation);
        let _ = writeln!(out, "dtfs_kep_stream_last_cut_generation {}", self.last_cut_generation);
        let _ = writeln!(out, "dtfs_kep_stream_last_cut_seq {}", self.last_cut_seq);
        let _ = writeln!(out, "dtfs_kep_stream_baseline_end_generation {}", self.baseline_end_generation);
        let _ = writeln!(out, "dtfs_kep_stream_kernel_export_epoch {}", self.lineage.unwrap_or(0));
        let _ = writeln!(out, "dtfs_kep_stream_epoch_records_total {}", self.epoch_records);
        let _ = writeln!(out, "dtfs_kep_stream_lineage_changes_total {}", self.lineage_changes);
        let _ = writeln!(out, "dtfs_kep_stream_ack_batches_total {}", self.ack_batches);
        let _ = writeln!(out, "dtfs_kep_stream_acked_seq {}", self.acked_seq);
        let _ = writeln!(out, "dtfs_kep_stream_baseline_requests_total {}", self.baseline_requests);
        let _ = writeln!(out, "dtfs_kep_stream_idle_steps_total {}", self.idle_steps);
        let _ = writeln!(out, "dtfs_kep_stream_errors_total {}", self.stream_errors);
        let _ = writeln!(out, "dtfs_kep_stream_content_reads_total {}", self.content_reads);
        let _ = writeln!(out, "dtfs_kep_stream_content_read_bytes_total {}", self.content_bytes);
        let _ = writeln!(out, "dtfs_kep_stream_content_missing_total {}", self.content_missing);
        let _ = writeln!(out, "dtfs_kep_stream_content_busy_total {}", self.content_busy);
        let _ = writeln!(out, "dtfs_kep_stream_content_failures_total {}", self.content_other_failures);
        let _ = writeln!(out, "dtfs_kep_stream_content_ack_failures_total {}", self.content_acks_failed);
        for (kind, count) in self.by_type.iter().enumerate() {
            if *count > 0 {
                let _ = writeln!(
                    out,
                    "dtfs_kep_stream_records_by_type{{type=\"{}\"}} {}",
                    type_name(kind as u16),
                    count
                );
            }
        }
        if self.unknown_types > 0 {
            let _ = writeln!(
                out,
                "dtfs_kep_stream_records_by_type{{type=\"unknown\"}} {}",
                self.unknown_types
            );
        }
    }
}

/// Export source decorator: forwards every operation and audits the record
/// stream and content reads. The audit handle is shared with the exporter's
/// status/metrics observer, which reports it without touching the loop.
pub struct AuditedSource<S> {
    inner: S,
    audit: Arc<Mutex<StreamAudit>>,
}

impl<S> AuditedSource<S> {
    /// Wrap a source with a private audit handle (no observer).
    #[allow(dead_code)] // used by the export-ops unit tests
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            audit: Arc::new(Mutex::new(StreamAudit::default())),
        }
    }

    pub fn with_handle(inner: S, handle: Arc<Mutex<StreamAudit>>) -> Self {
        Self {
            inner,
            audit: handle,
        }
    }

    pub fn inner(&self) -> &S {
        &self.inner
    }

    fn audit(&self) -> MutexGuard<'_, StreamAudit> {
        self.audit
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl<S: ContentSource> ContentSource for AuditedSource<S> {
    fn read_content(&mut self, cid: u64, digest: &[u8; 32], len: u64) -> Result<Vec<u8>> {
        let result = self.inner.read_content(cid, digest, len);
        match &result {
            Ok(bytes) => self.audit().note_content_read(bytes.len()),
            Err(error) => self.audit().note_content_error(error.code),
        }
        result
    }

    fn acknowledge(&mut self, digest: &[u8; 32], status: i32) -> Result<()> {
        let result = self.inner.acknowledge(digest, status);
        if result.is_err() {
            self.audit().note_content_ack_error();
        }
        result
    }
}

impl<S: ExportSource> ExportSource for AuditedSource<S> {
    fn next_step(&mut self) -> Result<StreamStep> {
        let step = match self.inner.next_step() {
            Ok(step) => step,
            Err(error) => {
                self.audit().note_stream_error(&error);
                return Err(error);
            }
        };
        match &step {
            StreamStep::Record(bytes) => {
                self.audit().observe(bytes)?;
            }
            StreamStep::Idle => self.audit().note_idle(),
            StreamStep::End => self.audit().note_end(),
        }
        Ok(step)
    }

    fn ack_cursor(&mut self, seq: u64) -> Result<()> {
        self.inner.ack_cursor(seq)?;
        self.audit().note_ack_batch(seq);
        Ok(())
    }

    fn request_baseline(&mut self) -> Result<()> {
        self.inner.request_baseline()?;
        self.audit().note_baseline_request();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dtfs_core::kep::record::*;

    fn epoch(seq: u64, aux: u64) -> Vec<u8> {
        encode_record(
            TYPE_EPOCH,
            FLAG_BASELINE_CONTEXT,
            seq,
            7,
            0,
            aux,
            &EpochBody {
                basis: Basis::Fresh,
                tree_gran: 1 << 20,
                layout_epoch: 1,
                next_ino: 9,
            }
            .encode(),
        )
    }

    fn node(seq: u64, ino: u64) -> Vec<u8> {
        encode_node(
            0,
            seq,
            7,
            ino,
            &NodeBody {
                kind: 1,
                mode: 0o644,
                nlink: 1,
                parent: 1,
                size: 4,
                generation: 3,
                ..NodeBody::default()
            },
        )
    }

    #[test]
    fn peek_reads_full_64_bit_identity_and_cut_watermarks() {
        let ino = (1u64 << 40) + 7; // LOCAL_META lease base, over u32
        let record = node(11, ino);
        let peek = peek_record(&record).unwrap();
        assert_eq!(peek.kind, TYPE_NODE);
        assert_eq!(peek.type_name, "node");
        assert_eq!(peek.seq, 11);
        assert_eq!(peek.ino, ino);
        assert_ne!(peek.ino as u32 as u64, ino, "ino must not be truncated");
        assert_eq!(peek.body_len, 96);
        let cut = encode_cut(12, 7, 42);
        let peek = peek_record(&cut).unwrap();
        assert_eq!(peek.body_generation, Some(42));
        let end = encode_baseline_end(13, 7, 4096, 3);
        let peek = peek_record(&end).unwrap();
        assert_eq!(peek.body_generation, Some(7));
        assert_eq!(peek.next_ino, Some(4096));
        let epoch_record = epoch(1, 99);
        assert_eq!(peek_record(&epoch_record).unwrap().aux, 99);
    }

    #[test]
    fn oversize_and_short_records_are_bounded_terminal_errors() {
        // Declared body over the frozen bound: EMSGSIZE, not a parse attempt.
        let mut header = vec![0u8; KEP_HDR_BYTES];
        header[0..2].copy_from_slice(&TYPE_NODE.to_be_bytes());
        header[8..12].copy_from_slice(&((KEP_BODY_MAX as u32) + 1).to_be_bytes());
        let error = peek_record(&header).unwrap_err();
        assert_eq!(error.code, libc::EMSGSIZE);
        assert!(error.message.contains("exceeds"));
        // Declared body longer than the delivered bytes: EINVAL.
        let full = node(1, 2);
        let error = peek_record(&full[..full.len() - 5]).unwrap_err();
        assert_eq!(error.code, libc::EINVAL);
        // Shorter than the header itself.
        assert_eq!(peek_record(&full[..10]).unwrap_err().code, libc::EINVAL);
    }

    #[test]
    fn sequence_must_advance_by_exactly_one_within_a_lineage() {
        let mut audit = StreamAudit::default();
        audit.observe(&epoch(1, 5)).unwrap();
        audit.observe(&node(2, 2)).unwrap();
        // Duplicate sequence.
        let error = audit.observe(&node(2, 3)).unwrap_err();
        assert_eq!(error.code, libc::EIO);
        assert!(error.message.contains("did not advance"));
        // Skipped sequence: the consumer refuses the truncated stream.
        let error = audit.observe(&node(4, 3)).unwrap_err();
        assert_eq!(error.code, libc::EIO);
        assert!(error.message.contains("skipped 1 record"));
        assert_eq!(audit.last_seq(), 2);
    }

    #[test]
    fn a_new_epoch_lineage_may_restart_the_sequence() {
        let mut audit = StreamAudit::default();
        audit.observe(&epoch(10, 5)).unwrap();
        audit.observe(&node(11, 2)).unwrap();
        // Same lineage: a restart is a protocol violation.
        assert_eq!(audit.observe(&node(1, 2)).unwrap_err().code, libc::EIO);
        // New lineage (module reload): sequence restarts legitimately.
        audit.observe(&epoch(1, 6)).unwrap();
        assert_eq!(audit.kernel_export_epoch(), Some(6));
        assert_eq!(audit.lineage_changes, 1);
        audit.observe(&node(2, 2)).unwrap();
        assert_eq!(audit.last_seq(), 2);
    }

    #[test]
    fn generation_hooks_and_content_accounting_render() {
        let mut audit = StreamAudit::default();
        audit.observe(&epoch(1, 5)).unwrap();
        audit.observe(&node(2, 2)).unwrap();
        audit.observe(&encode_cut(3, 8, 8)).unwrap();
        audit.observe(&encode_baseline_end(4, 8, 64, 2)).unwrap();
        assert_eq!(audit.last_cut_generation(), 8);
        assert_eq!(audit.last_seq(), 4);
        audit.note_content_read(4);
        audit.note_content_error(libc::ENODATA);
        audit.note_content_error(libc::EBUSY);
        audit.note_content_error(libc::EIO);
        audit.note_content_ack_error();
        audit.note_baseline_request();
        let status = audit.status_json();
        assert_eq!(status["records_total"], 4);
        assert_eq!(status["kernel_export_epoch"], 5);
        assert_eq!(status["generation"]["last_cut"], 8);
        assert_eq!(status["content"]["reads"], 1);
        assert_eq!(status["content"]["missing"], 1);
        assert_eq!(status["content"]["busy"], 1);
        assert_eq!(status["content"]["failures"], 1);
        assert_eq!(status["content"]["acks_failed"], 1);
        assert_eq!(status["by_type"]["node"], 1);
        assert_eq!(status["integrity"], "ok");
        let mut text = String::new();
        audit.metrics_text(&mut text);
        assert!(text.contains("dtfs_kep_stream_last_cut_generation 8"));
        assert!(text.contains("dtfs_kep_stream_kernel_export_epoch 5"));
        audit.mark_failed();
        assert_eq!(audit.status_json()["integrity"], "failed");
    }
}
