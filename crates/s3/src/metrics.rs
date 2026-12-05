//! Lock-free atomic metrics and Prometheus text exposition renderer for `dtfs-s3`.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};

/// Atomic counters & gauges tracking S3 gateway operations, direct-BOS bytes,
/// dedup hits, retries, HTTP errors, active multipart uploads, and coherence events.
#[derive(Debug, Default)]
pub struct S3Metrics {
    pub put_ops: AtomicU64,
    pub get_ops: AtomicU64,
    pub head_ops: AtomicU64,
    pub delete_ops: AtomicU64,
    pub list_ops: AtomicU64,
    pub copy_ops: AtomicU64,
    pub multipart_create_ops: AtomicU64,
    pub multipart_upload_part_ops: AtomicU64,
    pub multipart_upload_part_copy_ops: AtomicU64,
    pub multipart_complete_ops: AtomicU64,
    pub multipart_abort_ops: AtomicU64,
    pub multipart_list_ops: AtomicU64,
    pub bytes_in: AtomicU64,
    pub bytes_out: AtomicU64,
    pub bos_put_bytes: AtomicU64,
    pub bos_get_bytes: AtomicU64,
    pub dedup_hits: AtomicU64,
    pub estale_retries: AtomicU64,
    pub errors_4xx: AtomicU64,
    pub errors_5xx: AtomicU64,
    pub active_uploads: AtomicI64,
    pub coherence_invalidations: AtomicU64,
}

impl S3Metrics {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn inc_put(&self) {
        self.put_ops.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_get(&self) {
        self.get_ops.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_head(&self) {
        self.head_ops.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_delete(&self) {
        self.delete_ops.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_list(&self) {
        self.list_ops.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_copy(&self) {
        self.copy_ops.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_multipart_create(&self) {
        self.multipart_create_ops.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_multipart_upload_part(&self) {
        self.multipart_upload_part_ops
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_multipart_upload_part_copy(&self) {
        self.multipart_upload_part_copy_ops
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_multipart_complete(&self) {
        self.multipart_complete_ops.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_multipart_abort(&self) {
        self.multipart_abort_ops.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_multipart_list(&self) {
        self.multipart_list_ops.fetch_add(1, Ordering::Relaxed);
    }

    pub fn add_bytes_in(&self, n: u64) {
        self.bytes_in.fetch_add(n, Ordering::Relaxed);
    }

    pub fn add_bytes_out(&self, n: u64) {
        self.bytes_out.fetch_add(n, Ordering::Relaxed);
    }

    pub fn add_bos_put_bytes(&self, n: u64) {
        self.bos_put_bytes.fetch_add(n, Ordering::Relaxed);
    }

    pub fn add_bos_get_bytes(&self, n: u64) {
        self.bos_get_bytes.fetch_add(n, Ordering::Relaxed);
    }

    pub fn inc_dedup_hits(&self, n: u64) {
        self.dedup_hits.fetch_add(n, Ordering::Relaxed);
    }

    pub fn inc_estale_retries(&self) {
        self.estale_retries.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_http_status(&self, status: u16) {
        if (400..500).contains(&status) {
            self.errors_4xx.fetch_add(1, Ordering::Relaxed);
        } else if status >= 500 {
            self.errors_5xx.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn inc_active_uploads(&self) {
        self.active_uploads.fetch_add(1, Ordering::Relaxed);
    }

    pub fn dec_active_uploads(&self) {
        self.active_uploads.fetch_sub(1, Ordering::Relaxed);
    }

    pub fn inc_coherence_invalidations(&self, n: u64) {
        self.coherence_invalidations.fetch_add(n, Ordering::Relaxed);
    }

    /// Renders all metrics in Prometheus text exposition format (version 0.0.4).
    pub fn render_prometheus(&self) -> String {
        let mut out = String::with_capacity(2048);

        let _ = writeln!(out, "# HELP dtfs_s3_ops_total Total S3 operations handled by operation type.");
        let _ = writeln!(out, "# TYPE dtfs_s3_ops_total counter");
        let _ = writeln!(out, "dtfs_s3_ops_total{{op=\"put\"}} {}", self.put_ops.load(Ordering::Relaxed));
        let _ = writeln!(out, "dtfs_s3_ops_total{{op=\"get\"}} {}", self.get_ops.load(Ordering::Relaxed));
        let _ = writeln!(out, "dtfs_s3_ops_total{{op=\"head\"}} {}", self.head_ops.load(Ordering::Relaxed));
        let _ = writeln!(out, "dtfs_s3_ops_total{{op=\"delete\"}} {}", self.delete_ops.load(Ordering::Relaxed));
        let _ = writeln!(out, "dtfs_s3_ops_total{{op=\"list\"}} {}", self.list_ops.load(Ordering::Relaxed));
        let _ = writeln!(out, "dtfs_s3_ops_total{{op=\"copy\"}} {}", self.copy_ops.load(Ordering::Relaxed));
        let _ = writeln!(out, "dtfs_s3_ops_total{{op=\"multipart_create\"}} {}", self.multipart_create_ops.load(Ordering::Relaxed));
        let _ = writeln!(out, "dtfs_s3_ops_total{{op=\"multipart_upload_part\"}} {}", self.multipart_upload_part_ops.load(Ordering::Relaxed));
        let _ = writeln!(out, "dtfs_s3_ops_total{{op=\"multipart_upload_part_copy\"}} {}", self.multipart_upload_part_copy_ops.load(Ordering::Relaxed));
        let _ = writeln!(out, "dtfs_s3_ops_total{{op=\"multipart_complete\"}} {}", self.multipart_complete_ops.load(Ordering::Relaxed));
        let _ = writeln!(out, "dtfs_s3_ops_total{{op=\"multipart_abort\"}} {}", self.multipart_abort_ops.load(Ordering::Relaxed));
        let _ = writeln!(out, "dtfs_s3_ops_total{{op=\"multipart_list\"}} {}", self.multipart_list_ops.load(Ordering::Relaxed));

        let _ = writeln!(out, "# HELP dtfs_s3_bytes_in_total Total decoded object payload bytes received from S3 clients.");
        let _ = writeln!(out, "# TYPE dtfs_s3_bytes_in_total counter");
        let _ = writeln!(out, "dtfs_s3_bytes_in_total {}", self.bytes_in.load(Ordering::Relaxed));

        let _ = writeln!(out, "# HELP dtfs_s3_bytes_out_total Total object payload bytes served to S3 clients.");
        let _ = writeln!(out, "# TYPE dtfs_s3_bytes_out_total counter");
        let _ = writeln!(out, "dtfs_s3_bytes_out_total {}", self.bytes_out.load(Ordering::Relaxed));

        let _ = writeln!(out, "# HELP dtfs_s3_bos_put_bytes_total Total bytes uploaded directly to BOS/S3 backend shards.");
        let _ = writeln!(out, "# TYPE dtfs_s3_bos_put_bytes_total counter");
        let _ = writeln!(out, "dtfs_s3_bos_put_bytes_total {}", self.bos_put_bytes.load(Ordering::Relaxed));

        let _ = writeln!(out, "# HELP dtfs_s3_bos_get_bytes_total Total bytes downloaded directly from BOS/S3 backend shards.");
        let _ = writeln!(out, "# TYPE dtfs_s3_bos_get_bytes_total counter");
        let _ = writeln!(out, "dtfs_s3_bos_get_bytes_total {}", self.bos_get_bytes.load(Ordering::Relaxed));

        let _ = writeln!(out, "# HELP dtfs_s3_dedup_hits_total Total chunk deduplication hits avoiding BOS upload.");
        let _ = writeln!(out, "# TYPE dtfs_s3_dedup_hits_total counter");
        let _ = writeln!(out, "dtfs_s3_dedup_hits_total {}", self.dedup_hits.load(Ordering::Relaxed));

        let _ = writeln!(out, "# HELP dtfs_s3_estale_retries_total Total GC-safe ESTALE re-upload retries.");
        let _ = writeln!(out, "# TYPE dtfs_s3_estale_retries_total counter");
        let _ = writeln!(out, "dtfs_s3_estale_retries_total {}", self.estale_retries.load(Ordering::Relaxed));

        let _ = writeln!(out, "# HELP dtfs_s3_errors_total Total S3 HTTP error responses by class.");
        let _ = writeln!(out, "# TYPE dtfs_s3_errors_total counter");
        let _ = writeln!(out, "dtfs_s3_errors_total{{class=\"4xx\"}} {}", self.errors_4xx.load(Ordering::Relaxed));
        let _ = writeln!(out, "dtfs_s3_errors_total{{class=\"5xx\"}} {}", self.errors_5xx.load(Ordering::Relaxed));

        let _ = writeln!(out, "# HELP dtfs_s3_active_uploads Current in-progress multipart upload sessions.");
        let _ = writeln!(out, "# TYPE dtfs_s3_active_uploads gauge");
        let _ = writeln!(out, "dtfs_s3_active_uploads {}", self.active_uploads.load(Ordering::Relaxed).max(0));

        let _ = writeln!(out, "# HELP dtfs_s3_coherence_invalidations_total Total coherence invalidation events processed.");
        let _ = writeln!(out, "# TYPE dtfs_s3_coherence_invalidations_total counter");
        let _ = writeln!(out, "dtfs_s3_coherence_invalidations_total {}", self.coherence_invalidations.load(Ordering::Relaxed));

        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_prometheus_text() {
        let m = S3Metrics::new();
        m.inc_put();
        m.inc_get();
        m.inc_head();
        m.inc_delete();
        m.inc_list();
        m.inc_copy();
        m.inc_multipart_create();
        m.inc_multipart_upload_part();
        m.inc_multipart_upload_part_copy();
        m.inc_multipart_complete();
        m.inc_multipart_abort();
        m.inc_multipart_list();
        m.add_bytes_in(1024);
        m.add_bytes_out(2048);
        m.add_bos_put_bytes(512);
        m.add_bos_get_bytes(1024);
        m.inc_dedup_hits(3);
        m.inc_estale_retries();
        m.record_http_status(404);
        m.record_http_status(503);
        m.inc_active_uploads();
        m.inc_coherence_invalidations(7);

        let text = m.render_prometheus();
        assert!(text.contains("dtfs_s3_ops_total{op=\"put\"} 1\n"));
        assert!(text.contains("dtfs_s3_ops_total{op=\"multipart_complete\"} 1\n"));
        assert!(text.contains("dtfs_s3_bytes_in_total 1024\n"));
        assert!(text.contains("dtfs_s3_bytes_out_total 2048\n"));
        assert!(text.contains("dtfs_s3_bos_put_bytes_total 512\n"));
        assert!(text.contains("dtfs_s3_bos_get_bytes_total 1024\n"));
        assert!(text.contains("dtfs_s3_dedup_hits_total 3\n"));
        assert!(text.contains("dtfs_s3_estale_retries_total 1\n"));
        assert!(text.contains("dtfs_s3_errors_total{class=\"4xx\"} 1\n"));
        assert!(text.contains("dtfs_s3_errors_total{class=\"5xx\"} 1\n"));
        assert!(text.contains("dtfs_s3_active_uploads 1\n"));
        assert!(text.contains("dtfs_s3_coherence_invalidations_total 7\n"));
    }
}
