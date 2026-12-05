//! `dtfs_s3`: Unified Standard S3 Direct-BOS Gateway for DTFS v0.3.
//!
//! Bypasses `dtfs-server` for 100% of object payloads (streaming directly to/from
//! 5-shard BOS or `local_backend`) while using pure-metadata Direct S3 &
//! Coherence endpoints on `dtfs-server`.

pub mod addressing;
pub mod auth;
pub mod bos_compat;
pub mod checksum;
pub mod config;
pub mod data_plane;
pub mod error;
pub mod handler;
pub mod meta_client;
pub mod metrics;
pub mod multipart;
pub mod xml;

use crate::config::ResolvedConfig;
use crate::data_plane::DataPlane;
use crate::handler::{handle_metrics_request, handle_s3_request, HandlerContext};
use crate::meta_client::{spawn_coherence_subscriber, MetaClient};
use crate::metrics::S3Metrics;
use crate::multipart::MultipartManager;
use dtfs_core::{direct::DirectStorageLayout, Result};
use hyper::server::conn::Http;
use hyper::service::service_fn;
use hyper::{Body, Request};
use std::collections::VecDeque;
use std::convert::Infallible;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpListener;
use tokio::sync::{watch, Semaphore};

/// Maximum concurrent client TCP connections accepted by the S3 gateway.
const MAX_CONCURRENT_CONNECTIONS: usize = 2048;
/// Maximum concurrent observability TCP connections accepted by the metrics listener.
const MAX_METRICS_CONNECTIONS: usize = 256;

/// Top-level Standard S3 Direct-BOS Gateway runtime.
pub struct S3Gateway {
    config: Arc<ResolvedConfig>,
    metrics: Arc<S3Metrics>,
    meta: Arc<MetaClient>,
    data_plane: Arc<DataPlane>,
    multipart: Arc<MultipartManager>,
}

impl S3Gateway {
    /// Constructs a new `S3Gateway` from a secret-resolved `ResolvedConfig`.
    /// Storage layout (`DirectStorageLayout`) is discovered lazily on first data
    /// operation or eagerly via [`S3Gateway::init_layout`].
    pub fn new(resolved: ResolvedConfig) -> Result<Arc<Self>> {
        let config = Arc::new(resolved);
        let metrics = Arc::new(S3Metrics::new());
        let meta = Arc::new(MetaClient::from_resolved(&config)?);
        let data_plane = Arc::new(DataPlane::new(
            Arc::clone(&config),
            Arc::clone(&meta),
            Arc::clone(&metrics),
        ));
        let multipart = Arc::new(MultipartManager::new(
            Arc::clone(&data_plane),
            Arc::clone(&metrics),
            config.config.max_uploads,
            config.upload_ttl(),
        ));
        Ok(Arc::new(Self {
            config,
            metrics,
            meta,
            data_plane,
            multipart,
        }))
    }

    /// Constructs a new `S3Gateway` with a pre-discovered `DirectStorageLayout`
    /// (useful for deterministic in-process integration tests).
    pub fn new_with_layout(
        resolved: ResolvedConfig,
        layout: &DirectStorageLayout,
    ) -> Result<Arc<Self>> {
        let config = Arc::new(resolved);
        let metrics = Arc::new(S3Metrics::new());
        let meta = Arc::new(MetaClient::from_resolved(&config)?);
        let data_plane = Arc::new(DataPlane::new_with_layout(
            Arc::clone(&config),
            Arc::clone(&meta),
            Arc::clone(&metrics),
            layout,
        )?);
        let multipart = Arc::new(MultipartManager::new(
            Arc::clone(&data_plane),
            Arc::clone(&metrics),
            config.config.max_uploads,
            config.upload_ttl(),
        ));
        Ok(Arc::new(Self {
            config,
            metrics,
            meta,
            data_plane,
            multipart,
        }))
    }

    pub fn config(&self) -> &Arc<ResolvedConfig> {
        &self.config
    }

    pub fn metrics(&self) -> &Arc<S3Metrics> {
        &self.metrics
    }

    pub fn meta(&self) -> &Arc<MetaClient> {
        &self.meta
    }

    pub fn data_plane(&self) -> &Arc<DataPlane> {
        &self.data_plane
    }

    pub fn multipart(&self) -> &Arc<MultipartManager> {
        &self.multipart
    }

    /// Eagerly discovers storage geometry (`GET /api/v1/direct/layout`) from `dtfs-server`.
    pub async fn init_layout(&self) -> Result<()> {
        let _ = self.data_plane.ensure_layout(None).await?;
        Ok(())
    }

    fn handler_context(&self) -> Arc<HandlerContext> {
        Arc::new(HandlerContext {
            config: Arc::clone(&self.config),
            meta: Arc::clone(&self.meta),
            data_plane: Arc::clone(&self.data_plane),
            multipart: Arc::clone(&self.multipart),
            metrics: Arc::clone(&self.metrics),
        })
    }

    /// Serves Standard S3 HTTP/1.1 Keep-Alive + HTTP/2 traffic on `listener`
    /// alongside the coherence event subscriber and multipart lease maintenance loop
    /// until `shutdown` signals `true`.
    pub async fn serve(
        self: Arc<Self>,
        listener: TcpListener,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<()> {
        let coherence_handle = spawn_coherence_subscriber(
            Arc::clone(&self.meta),
            Arc::clone(&self.data_plane),
            Arc::clone(&self.metrics),
            shutdown.clone(),
        );
        let multipart_handle = Arc::clone(&self.multipart).spawn_maintenance(shutdown.clone());
        let ctx = self.handler_context();
        let conn_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));

        loop {
            let permit = tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                    continue;
                }
                res = Arc::clone(&conn_sem).acquire_owned() => match res {
                    Ok(p) => p,
                    Err(_) => break,
                }
            };
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        drop(permit);
                        break;
                    }
                }
                accepted = listener.accept() => {
                    let (stream, _peer) = match accepted {
                        Ok(pair) => pair,
                        Err(_) => {
                            drop(permit);
                            tokio::time::sleep(Duration::from_millis(5)).await;
                            continue;
                        }
                    };
                    let _ = stream.set_nodelay(true);
                    let conn_ctx = Arc::clone(&ctx);
                    tokio::spawn(async move {
                        let _conn_permit = permit;
                        let head_queue = Arc::new(Mutex::new(VecDeque::new()));
                        let passthrough = Arc::new(AtomicBool::new(false));
                        let svc_head_queue = Arc::clone(&head_queue);
                        let svc_passthrough = Arc::clone(&passthrough);
                        let svc = service_fn(move |req: Request<Body>| {
                            let req_ctx = Arc::clone(&conn_ctx);
                            if req.version() != http::Version::HTTP_2
                                && !svc_passthrough.load(Ordering::Relaxed)
                            {
                                if let Ok(mut q) = svc_head_queue.lock() {
                                    q.push_back(req.method() == http::Method::HEAD);
                                }
                            }
                            async move {
                                Ok::<_, Infallible>(handle_s3_request(req_ctx, req).await)
                            }
                        });
                        let wrapped =
                            Http1CanonicalHeaderStream::new(stream, head_queue, passthrough);
                        let mut http = Http::new();
                        http.http1_keep_alive(true);
                        http.http1_header_read_timeout(Duration::from_secs(30));
                        http.http2_adaptive_window(true);
                        http.http2_keep_alive_interval(Some(Duration::from_secs(30)));
                        http.http2_keep_alive_timeout(Duration::from_secs(20));
                        let _ = http.serve_connection(wrapped, svc).await;
                    });
                }
            }
        }

        let _ = tokio::time::timeout(Duration::from_secs(2), coherence_handle).await;
        let _ = tokio::time::timeout(Duration::from_secs(2), multipart_handle).await;
        Ok(())
    }

    /// Serves `/metrics` (Prometheus text 0.0.4) and `/healthz` on a dedicated
    /// observability listener until `shutdown` signals `true`.
    pub async fn serve_metrics(
        self: Arc<Self>,
        listener: TcpListener,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<()> {
        let metrics = Arc::clone(&self.metrics);
        let conn_sem = Arc::new(Semaphore::new(MAX_METRICS_CONNECTIONS));
        loop {
            let permit = tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                    continue;
                }
                res = Arc::clone(&conn_sem).acquire_owned() => match res {
                    Ok(p) => p,
                    Err(_) => break,
                }
            };
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        drop(permit);
                        break;
                    }
                }
                accepted = listener.accept() => {
                    let (stream, _peer) = match accepted {
                        Ok(pair) => pair,
                        Err(_) => {
                            drop(permit);
                            tokio::time::sleep(Duration::from_millis(5)).await;
                            continue;
                        }
                    };
                    let _ = stream.set_nodelay(true);
                    let conn_metrics = Arc::clone(&metrics);
                    tokio::spawn(async move {
                        let _conn_permit = permit;
                        let svc = service_fn(move |req: Request<Body>| {
                            let m = Arc::clone(&conn_metrics);
                            async move {
                                let resp =
                                    handle_metrics_request(&m, req.method(), req.uri().path());
                                Ok::<_, Infallible>(resp)
                            }
                        });
                        let mut http = Http::new();
                        http.http1_header_read_timeout(Duration::from_secs(15));
                        let _ = http.serve_connection(stream, svc).await;
                    });
                }
            }
        }
        Ok(())
    }
}

// ============================================================================
// HTTP/1.1 Canonical Response Header Casing Stream
// ============================================================================
//
// `hyper` 0.14 emits lowercase HTTP/1.1 header names (`etag`, `content-length`,
// `last-modified`), which breaks real-world S3/COS clients (such as
// `cos-python-sdk-v5`, whose `_response_headers` returns `dict(rt.headers)` and
// accesses case-sensitive `response['ETag']` / `response['Last-Modified']`).
//
// `Http1CanonicalHeaderStream` rewrites standard RFC HTTP header names in-place
// (identical byte length) strictly within HTTP/1.1 response header blocks while
// keeping `x-*` vendor headers lowercase, leaving HTTP/2 (`h2c`) and all body
// bytes untouched with zero-copy passthrough.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NextH1State {
    Header,
    FixedBody(u64),
    ChunkedSize,
    Passthrough,
}

impl NextH1State {
    fn into_state(self) -> H1WriteState {
        match self {
            NextH1State::Header => H1WriteState::Header,
            NextH1State::FixedBody(n) => H1WriteState::FixedBody(n),
            NextH1State::ChunkedSize => H1WriteState::ChunkedSize,
            NextH1State::Passthrough => H1WriteState::Passthrough,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum H1WriteState {
    Header,
    FlushHeader(NextH1State),
    FixedBody(u64),
    ChunkedSize,
    ChunkedData(u64),
    ChunkedCrlf(u8),
    ChunkedTrailers,
    Passthrough,
}

struct Http1CanonicalHeaderStream<S> {
    inner: S,
    head_queue: Arc<Mutex<VecDeque<bool>>>,
    passthrough: Arc<AtomicBool>,
    state: H1WriteState,
    hdr_buf: Vec<u8>,
    hdr_flush_pos: usize,
    chunk_line: Vec<u8>,
    seen_h1_prefix: bool,
}

impl<S> Http1CanonicalHeaderStream<S> {
    fn new(
        inner: S,
        head_queue: Arc<Mutex<VecDeque<bool>>>,
        passthrough: Arc<AtomicBool>,
    ) -> Self {
        Self {
            inner,
            head_queue,
            passthrough,
            state: H1WriteState::Header,
            hdr_buf: Vec::new(),
            hdr_flush_pos: 0,
            chunk_line: Vec::new(),
            seen_h1_prefix: false,
        }
    }

    fn mark_passthrough(&self) {
        self.passthrough.store(true, Ordering::Relaxed);
        if let Ok(mut q) = self.head_queue.lock() {
            q.clear();
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Http1CanonicalHeaderStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> Http1CanonicalHeaderStream<S> {
    fn poll_flush_buffered_header(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.hdr_flush_pos < self.hdr_buf.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.hdr_buf[self.hdr_flush_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero while flushing canonicalized HTTP/1.1 headers",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    self.hdr_flush_pos += n;
                }
            }
        }
        if let H1WriteState::FlushHeader(next) = self.state {
            self.hdr_buf.clear();
            self.hdr_flush_pos = 0;
            if next == NextH1State::Passthrough {
                self.mark_passthrough();
            }
            self.state = next.into_state();
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Http1CanonicalHeaderStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if matches!(self.state, H1WriteState::FlushHeader(_)) {
            match self.poll_flush_buffered_header(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
        }

        match self.state {
            H1WriteState::Passthrough => Pin::new(&mut self.inner).poll_write(cx, buf),
            H1WriteState::FlushHeader(_) => unreachable!("flushed above"),
            H1WriteState::Header => {
                if !self.seen_h1_prefix {
                    const H1_PREFIX: &[u8] = b"HTTP/1.";
                    let prev_len = self.hdr_buf.len();
                    let check_len = (H1_PREFIX.len().saturating_sub(prev_len)).min(buf.len());
                    let mismatch = (0..check_len).any(|i| buf[i] != H1_PREFIX[prev_len + i]);
                    if mismatch {
                        self.mark_passthrough();
                        if self.hdr_buf.is_empty() {
                            self.state = H1WriteState::Passthrough;
                            return Pin::new(&mut self.inner).poll_write(cx, buf);
                        }
                        self.hdr_flush_pos = 0;
                        self.state = H1WriteState::FlushHeader(NextH1State::Passthrough);
                        match self.poll_flush_buffered_header(cx) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {
                                return Pin::new(&mut self.inner).poll_write(cx, buf);
                            }
                        }
                    }
                    if prev_len + check_len >= H1_PREFIX.len() {
                        self.seen_h1_prefix = true;
                    }
                }

                if let Some(take) = find_crlf_crlf_end(&self.hdr_buf, buf) {
                    self.hdr_buf.extend_from_slice(&buf[..take]);
                    canonicalize_h1_header_block(&mut self.hdr_buf);
                    let next = classify_h1_response_body(&self.hdr_buf, &self.head_queue);
                    if next == NextH1State::Passthrough {
                        self.mark_passthrough();
                    }
                    self.hdr_flush_pos = 0;
                    self.state = H1WriteState::FlushHeader(next);
                    // Opportunistically flush the rewritten header block immediately;
                    // if the socket is momentarily full (`Pending`), the bytes are
                    // already buffered and will drain on the next write or flush.
                    if let Poll::Ready(Err(e)) = self.poll_flush_buffered_header(cx) {
                        return Poll::Ready(Err(e));
                    }
                    return Poll::Ready(Ok(take));
                }

                if self.hdr_buf.len() + buf.len() > 65536 {
                    self.mark_passthrough();
                    self.hdr_buf.extend_from_slice(buf);
                    self.hdr_flush_pos = 0;
                    self.state = H1WriteState::FlushHeader(NextH1State::Passthrough);
                    if let Poll::Ready(Err(e)) = self.poll_flush_buffered_header(cx) {
                        return Poll::Ready(Err(e));
                    }
                    return Poll::Ready(Ok(buf.len()));
                }

                self.hdr_buf.extend_from_slice(buf);
                Poll::Ready(Ok(buf.len()))
            }
            H1WriteState::FixedBody(rem) => {
                let to_write = buf.len().min(rem.min(usize::MAX as u64) as usize);
                let written = match Pin::new(&mut self.inner).poll_write(cx, &buf[..to_write]) {
                    Poll::Ready(Ok(n)) => n,
                    other => return other,
                };
                let left = rem - written as u64;
                self.state = if left == 0 {
                    H1WriteState::Header
                } else {
                    H1WriteState::FixedBody(left)
                };
                Poll::Ready(Ok(written))
            }
            H1WriteState::ChunkedSize => {
                let take = find_crlf_end(&self.chunk_line, buf).unwrap_or(buf.len());
                let written = match Pin::new(&mut self.inner).poll_write(cx, &buf[..take]) {
                    Poll::Ready(Ok(n)) => n,
                    other => return other,
                };
                self.chunk_line.extend_from_slice(&buf[..written]);
                if self.chunk_line.len() > 1024 {
                    self.chunk_line.clear();
                    self.mark_passthrough();
                    self.state = H1WriteState::Passthrough;
                    return Poll::Ready(Ok(written));
                }
                if self.chunk_line.ends_with(b"\r\n") {
                    let line_end = self.chunk_line.len() - 2;
                    let size_opt = std::str::from_utf8(&self.chunk_line[..line_end])
                        .ok()
                        .and_then(|s| s.split(';').next())
                        .and_then(|hex| u64::from_str_radix(hex.trim(), 16).ok());
                    self.chunk_line.clear();
                    self.state = match size_opt {
                        Some(0) => H1WriteState::ChunkedTrailers,
                        Some(n) => H1WriteState::ChunkedData(n),
                        None => {
                            self.mark_passthrough();
                            H1WriteState::Passthrough
                        }
                    };
                }
                Poll::Ready(Ok(written))
            }
            H1WriteState::ChunkedData(rem) => {
                let to_write = buf.len().min(rem.min(usize::MAX as u64) as usize);
                let written = match Pin::new(&mut self.inner).poll_write(cx, &buf[..to_write]) {
                    Poll::Ready(Ok(n)) => n,
                    other => return other,
                };
                let left = rem - written as u64;
                self.state = if left == 0 {
                    H1WriteState::ChunkedCrlf(2)
                } else {
                    H1WriteState::ChunkedData(left)
                };
                Poll::Ready(Ok(written))
            }
            H1WriteState::ChunkedCrlf(rem) => {
                let to_write = buf.len().min(rem as usize);
                let written = match Pin::new(&mut self.inner).poll_write(cx, &buf[..to_write]) {
                    Poll::Ready(Ok(n)) => n,
                    other => return other,
                };
                let left = rem - written as u8;
                self.state = if left == 0 {
                    H1WriteState::ChunkedSize
                } else {
                    H1WriteState::ChunkedCrlf(left)
                };
                Poll::Ready(Ok(written))
            }
            H1WriteState::ChunkedTrailers => {
                let take = find_crlf_end(&self.chunk_line, buf).unwrap_or(buf.len());
                let written = match Pin::new(&mut self.inner).poll_write(cx, &buf[..take]) {
                    Poll::Ready(Ok(n)) => n,
                    other => return other,
                };
                self.chunk_line.extend_from_slice(&buf[..written]);
                if self.chunk_line.len() > 8192 {
                    self.chunk_line.clear();
                    self.mark_passthrough();
                    self.state = H1WriteState::Passthrough;
                    return Poll::Ready(Ok(written));
                }
                if self.chunk_line.ends_with(b"\r\n") {
                    let is_empty = self.chunk_line.len() == 2;
                    self.chunk_line.clear();
                    if is_empty {
                        self.state = H1WriteState::Header;
                    }
                }
                Poll::Ready(Ok(written))
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if matches!(self.state, H1WriteState::FlushHeader(_)) {
            match self.poll_flush_buffered_header(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if matches!(self.state, H1WriteState::FlushHeader(_)) {
            match self.poll_flush_buffered_header(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn find_crlf_crlf_end(existing: &[u8], incoming: &[u8]) -> Option<usize> {
    if existing.is_empty() {
        return incoming
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .map(|p| p + 4);
    }
    let tail_len = existing.len().min(3);
    let mut window = Vec::with_capacity(tail_len + incoming.len());
    window.extend_from_slice(&existing[existing.len() - tail_len..]);
    window.extend_from_slice(incoming);
    window
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| (p + 4).saturating_sub(tail_len))
}

fn find_crlf_end(existing: &[u8], incoming: &[u8]) -> Option<usize> {
    if existing.ends_with(b"\r") && incoming.starts_with(b"\n") {
        return Some(1);
    }
    incoming
        .windows(2)
        .position(|w| w == b"\r\n")
        .map(|p| p + 2)
}

fn canonicalize_h1_header_block(hdr: &mut [u8]) {
    let mut pos = match hdr.windows(2).position(|w| w == b"\r\n") {
        Some(p) => p + 2,
        None => return,
    };
    while pos < hdr.len() {
        let Some(rel_end) = hdr[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        if rel_end == 0 {
            break;
        }
        let line_end = pos + rel_end;
        if let Some(rel_colon) = hdr[pos..line_end].iter().position(|&b| b == b':') {
            let name = &mut hdr[pos..pos + rel_colon];
            let replacement: Option<&[u8]> = if name.eq_ignore_ascii_case(b"etag") {
                Some(b"ETag")
            } else if name.eq_ignore_ascii_case(b"content-length") {
                Some(b"Content-Length")
            } else if name.eq_ignore_ascii_case(b"content-type") {
                Some(b"Content-Type")
            } else if name.eq_ignore_ascii_case(b"content-md5") {
                Some(b"Content-MD5")
            } else if name.eq_ignore_ascii_case(b"last-modified") {
                Some(b"Last-Modified")
            } else if name.eq_ignore_ascii_case(b"accept-ranges") {
                Some(b"Accept-Ranges")
            } else if name.eq_ignore_ascii_case(b"content-range") {
                Some(b"Content-Range")
            } else if name.eq_ignore_ascii_case(b"cache-control") {
                Some(b"Cache-Control")
            } else if name.eq_ignore_ascii_case(b"content-disposition") {
                Some(b"Content-Disposition")
            } else if name.eq_ignore_ascii_case(b"content-encoding") {
                Some(b"Content-Encoding")
            } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
                Some(b"Transfer-Encoding")
            } else if name.eq_ignore_ascii_case(b"connection") {
                Some(b"Connection")
            } else if name.eq_ignore_ascii_case(b"date") {
                Some(b"Date")
            } else if name.eq_ignore_ascii_case(b"server") {
                Some(b"Server")
            } else if name.eq_ignore_ascii_case(b"location") {
                Some(b"Location")
            } else if name.eq_ignore_ascii_case(b"expires") {
                Some(b"Expires")
            } else {
                None
            };
            if let Some(canonical) = replacement {
                debug_assert_eq!(name.len(), canonical.len());
                name.copy_from_slice(canonical);
            }
        }
        pos = line_end + 2;
    }
}

fn classify_h1_response_body(
    hdr: &[u8],
    head_queue: &Arc<Mutex<VecDeque<bool>>>,
) -> NextH1State {
    let first_line_end = match hdr.windows(2).position(|w| w == b"\r\n") {
        Some(p) => p,
        None => return NextH1State::Passthrough,
    };
    let status_code: u16 = std::str::from_utf8(&hdr[..first_line_end])
        .ok()
        .and_then(|line| line.split_ascii_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(200);

    if (100..200).contains(&status_code) {
        return if status_code == 101 {
            NextH1State::Passthrough
        } else {
            NextH1State::Header
        };
    }

    let is_head = head_queue
        .lock()
        .ok()
        .and_then(|mut q| q.pop_front())
        .unwrap_or(false);
    if is_head || status_code == 204 || status_code == 304 {
        return NextH1State::Header;
    }

    let mut is_chunked = false;
    let mut content_length: Option<u64> = None;
    let mut pos = first_line_end + 2;
    while pos < hdr.len() {
        let Some(rel_end) = hdr[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        if rel_end == 0 {
            break;
        }
        let line = &hdr[pos..pos + rel_end];
        if let Some(colon) = line.iter().position(|&b| b == b':') {
            let name = &line[..colon];
            let val = std::str::from_utf8(&line[colon + 1..]).unwrap_or("").trim();
            if name.eq_ignore_ascii_case(b"transfer-encoding")
                && val.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            } else if name.eq_ignore_ascii_case(b"content-length") {
                if let Ok(n) = val.parse::<u64>() {
                    content_length = Some(n);
                }
            }
        }
        pos += rel_end + 2;
    }

    if is_chunked {
        NextH1State::ChunkedSize
    } else if let Some(n) = content_length {
        if n == 0 {
            NextH1State::Header
        } else {
            NextH1State::FixedBody(n)
        }
    } else {
        NextH1State::Passthrough
    }
}

#[cfg(test)]
mod h1_header_case_tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn canonicalizes_h1_headers_without_touching_body_or_vendor_headers() {
        let queue = Arc::new(Mutex::new(VecDeque::from([false, true, false, false])));
        let passthrough = Arc::new(AtomicBool::new(false));
        let out = Vec::<u8>::new();
        let mut s = Http1CanonicalHeaderStream::new(out, queue, Arc::clone(&passthrough));

        // 1) Fixed-length 200 OK whose body literally contains `\r\netag: "fake"\r\n`.
        let body1 = b"prefix\r\netag: \"fake\"\r\ncontent-md5: bad\r\n";
        let resp1 = format!(
            "HTTP/1.1 200 OK\r\netag: \"abc\"\r\ncontent-length: {}\r\ncontent-md5: xyz==\r\nlast-modified: Thu, 03 Dec 2026 10:00:00 GMT\r\nx-cos-request-id: req1\r\nx-cos-meta-sdk: cos-py\r\n\r\n",
            body1.len()
        );
        let mut wire = resp1.into_bytes();
        wire.extend_from_slice(body1);

        // 2) HEAD 200 OK with non-zero Content-Length (must NOT expect body bytes!).
        wire.extend_from_slice(
            b"HTTP/1.1 200 OK\r\netag: \"head\"\r\ncontent-length: 999999\r\n\r\n",
        );

        // 3) 100 Continue followed by chunked 200 OK.
        wire.extend_from_slice(b"HTTP/1.1 100 Continue\r\n\r\n");
        wire.extend_from_slice(
            b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\netag: \"chk\"\r\n\r\n12\r\n\r\netag: \"in-chunk\"\r\n0\r\n\r\n",
        );

        // 4) 204 No Content.
        wire.extend_from_slice(b"HTTP/1.1 204 No Content\r\nx-amz-request-id: r4\r\n\r\n");

        // Feed in adversarial 3-byte chunks to verify split-boundary handling.
        for chunk in wire.chunks(3) {
            s.write_all(chunk).await.unwrap();
        }
        s.flush().await.unwrap();

        let got = String::from_utf8(s.inner).unwrap();
        assert!(got.contains("HTTP/1.1 200 OK\r\nETag: \"abc\"\r\nContent-Length: 40\r\nContent-MD5: xyz==\r\nLast-Modified: Thu, 03 Dec 2026 10:00:00 GMT\r\nx-cos-request-id: req1\r\nx-cos-meta-sdk: cos-py\r\n\r\n"));
        assert!(got.contains("prefix\r\netag: \"fake\"\r\ncontent-md5: bad\r\n"));
        assert!(got.contains("HTTP/1.1 200 OK\r\nETag: \"head\"\r\nContent-Length: 999999\r\n\r\n"));
        assert!(got.contains("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nETag: \"chk\"\r\n\r\n12\r\n\r\netag: \"in-chunk\"\r\n0\r\n\r\n"));
        assert!(got.contains("HTTP/1.1 204 No Content\r\nx-amz-request-id: r4\r\n\r\n"));
    }

    #[tokio::test]
    async fn passthrough_preserves_http2_frames_verbatim() {
        let queue = Arc::new(Mutex::new(VecDeque::from([false, true])));
        let passthrough = Arc::new(AtomicBool::new(false));
        let mut s = Http1CanonicalHeaderStream::new(
            Vec::<u8>::new(),
            Arc::clone(&queue),
            Arc::clone(&passthrough),
        );
        let h2_frame = b"\x00\x00\x06\x04\x00\x00\x00\x00\x00\r\netag: untouched\r\n\r\n";
        s.write_all(h2_frame).await.unwrap();
        s.flush().await.unwrap();
        assert_eq!(s.inner, h2_frame);
        assert!(passthrough.load(Ordering::Relaxed));
        assert!(queue.lock().unwrap().is_empty());
    }
}
