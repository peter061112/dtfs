//! Minimal in-cluster Kubernetes REST client for the inline provisioner.
//!
//! The dtfs-ci build image's offline Cargo registry carries no `kube` /
//! `k8s-openapi` crates (checked 2026-11-12 against `.cache/cargo/registry`),
//! and the batch is required to stay offline-testable. This module therefore
//! implements only the surface the provisioner needs — GET/list/create/
//! merge-patch on the core and storage APIs — over the in-cluster HTTPS
//! endpoint with the projected service-account token. `Transport` is
//! injectable so the provisioner state machine is unit tested against a fake
//! API server with no network.

use serde_json::Value;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub const SERVICE_ACCOUNT_DIR: &str = "/var/run/secrets/kubernetes.io/serviceaccount";
/// Bounded list pagination and response body size for the minimal client.
pub const LIST_PAGE_SIZE: usize = 500;
pub const MAX_LIST_PAGES: usize = 100;
pub const MAX_RESPONSE_BYTES: usize = 8 << 20;
pub const TOKEN_PATH: &str = "/var/run/secrets/kubernetes.io/serviceaccount/token";
pub const CA_PATH: &str = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt";

#[derive(Debug, Clone, PartialEq)]
pub struct HttpRequest {
    pub method: &'static str,
    pub path: String,
    pub content_type: Option<&'static str>,
    pub body: Option<Vec<u8>>,
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

/// Transport boundary. The production implementation talks to the API server;
/// tests script responses and record requests.
pub trait Transport: Send + Sync {
    fn request<'a>(&'a self, request: HttpRequest) -> BoxFuture<'a, Result<HttpResponse, String>>;
}

#[derive(Debug, Clone, PartialEq)]
pub enum ApiError {
    NotFound,
    Conflict,
    Status(u16, String),
    Transport(String),
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ApiError::NotFound => write!(f, "not found"),
            ApiError::Conflict => write!(f, "conflict"),
            ApiError::Status(code, message) => write!(f, "status {code}: {message}"),
            ApiError::Transport(message) => write!(f, "transport: {message}"),
        }
    }
}

/// Percent-encode one path segment (DNS names need no escaping, but names are
/// not fully trusted input).
pub fn segment(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

pub fn pv_path(name: &str) -> String {
    format!("/api/v1/persistentvolumes/{}", segment(name))
}

pub fn pvc_path(namespace: &str, name: &str) -> String {
    format!(
        "/api/v1/namespaces/{}/persistentvolumeclaims/{}",
        segment(namespace),
        segment(name)
    )
}

pub fn events_path(namespace: &str) -> String {
    format!("/api/v1/namespaces/{}/events", segment(namespace))
}

pub fn sc_path(name: &str) -> String {
    format!("/apis/storage.k8s.io/v1/storageclasses/{}", segment(name))
}

pub struct Client {
    transport: Arc<dyn Transport>,
}

impl Client {
    pub fn new(transport: Arc<dyn Transport>) -> Self {
        Self { transport }
    }

    /// In-cluster client: HTTPS to KUBERNETES_SERVICE_HOST:PORT, service
    /// account CA and token. Fails closed when the environment is absent.
    pub fn in_cluster() -> Result<Self, String> {
        Ok(Self::new(Arc::new(InClusterTransport::from_env()?)))
    }

    async fn send(
        &self,
        method: &'static str,
        path: String,
        content_type: Option<&'static str>,
        body: Option<Value>,
    ) -> Result<HttpResponse, ApiError> {
        let body = body
            .map(|value| serde_json::to_vec(&value).map_err(|e| ApiError::Transport(e.to_string())))
            .transpose()?;
        self.transport
            .request(HttpRequest {
                method,
                path,
                content_type,
                body,
            })
            .await
            .map_err(ApiError::Transport)
    }

    pub async fn get(&self, path: &str) -> Result<Option<Value>, ApiError> {
        let response = self.send("GET", path.to_owned(), None, None).await?;
        match response.status {
            200..=299 => decode(&response.body).map(Some),
            404 => Ok(None),
            status => Err(status_error(status, &response.body)),
        }
    }

    pub async fn list(&self, path: &str) -> Result<Vec<Value>, ApiError> {
        let mut items = Vec::new();
        let mut token: Option<String> = None;
        for _ in 0..MAX_LIST_PAGES {
            let mut page_path = format!("{path}?limit={LIST_PAGE_SIZE}");
            if let Some(token) = &token {
                page_path.push_str("&continue=");
                page_path.push_str(&segment(token));
            }
            let response = self.send("GET", page_path, None, None).await?;
            if !(200..=299).contains(&response.status) {
                return Err(status_error(response.status, &response.body));
            }
            let value = decode(&response.body)?;
            let page = value
                .get("items")
                .and_then(Value::as_array)
                .ok_or_else(|| ApiError::Transport("list response lacks items".into()))?;
            items.extend(page.iter().cloned());
            match value.pointer("/metadata/continue").and_then(Value::as_str) {
                Some(next) if !next.is_empty() => token = Some(next.to_owned()),
                _ => return Ok(items),
            }
        }
        Err(ApiError::Transport(format!(
            "list pagination exceeded {MAX_LIST_PAGES} pages"
        )))
    }

    pub async fn create(&self, path: &str, body: &Value) -> Result<Value, ApiError> {
        let response = self
            .send(
                "POST",
                path.to_owned(),
                Some("application/json"),
                Some(body.clone()),
            )
            .await?;
        match response.status {
            200..=299 => decode(&response.body),
            409 => Err(ApiError::Conflict),
            status => Err(status_error(status, &response.body)),
        }
    }

    pub async fn delete(&self, path: &str) -> Result<Option<Value>, ApiError> {
        let response = self.send("DELETE", path.to_owned(), None, None).await?;
        match response.status {
            200..=299 => {
                if response.body.is_empty() {
                    Ok(None)
                } else {
                    decode(&response.body).map(Some)
                }
            }
            404 => Ok(None),
            409 => Err(ApiError::Conflict),
            status => Err(status_error(status, &response.body)),
        }
    }

    pub async fn patch(&self, path: &str, body: &Value) -> Result<Value, ApiError> {
        let response = self
            .send(
                "PATCH",
                path.to_owned(),
                Some("application/merge-patch+json"),
                Some(body.clone()),
            )
            .await?;
        match response.status {
            200..=299 => decode(&response.body),
            409 => Err(ApiError::Conflict),
            404 => Err(ApiError::NotFound),
            status => Err(status_error(status, &response.body)),
        }
    }
}

fn decode(body: &[u8]) -> Result<Value, ApiError> {
    serde_json::from_slice(body).map_err(|e| ApiError::Transport(format!("invalid JSON: {e}")))
}

fn status_error(status: u16, body: &[u8]) -> ApiError {
    let message = serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|value| {
            value
                .get("message")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .unwrap_or_else(|| String::from_utf8_lossy(body).trim().to_owned());
    match status {
        404 => ApiError::NotFound,
        409 => ApiError::Conflict,
        _ => ApiError::Status(status, message),
    }
}

pub struct InClusterTransport {
    client: reqwest::Client,
    base: String,
    token_file: PathBuf,
}

impl InClusterTransport {
    pub fn from_env() -> Result<Self, String> {
        let host = std::env::var("KUBERNETES_SERVICE_HOST").map_err(|_| {
            "KUBERNETES_SERVICE_HOST is missing (not running in-cluster)".to_string()
        })?;
        let port = std::env::var("KUBERNETES_SERVICE_PORT").unwrap_or_else(|_| "443".into());
        // IPv6 service hosts arrive unbracketed in the environment.
        let host = if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]")
        } else {
            host
        };
        let ca = std::fs::read(CA_PATH).map_err(|e| format!("read {CA_PATH}: {e}"))?;
        let certificate =
            reqwest::Certificate::from_pem(&ca).map_err(|e| format!("parse in-cluster CA: {e}"))?;
        let client = reqwest::Client::builder()
            .add_root_certificate(certificate)
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| format!("build API client: {e}"))?;
        Ok(Self {
            client,
            base: format!("https://{host}:{port}"),
            token_file: PathBuf::from(TOKEN_PATH),
        })
    }
}

impl Transport for InClusterTransport {
    fn request<'a>(&'a self, request: HttpRequest) -> BoxFuture<'a, Result<HttpResponse, String>> {
        Box::pin(async move {
            // Read per request: the projected token is rotated by kubelet.
            let token = std::fs::read_to_string(&self.token_file)
                .map_err(|e| format!("read service-account token: {e}"))?;
            let method = reqwest::Method::from_bytes(request.method.as_bytes())
                .map_err(|e| format!("method: {e}"))?;
            let mut builder = self
                .client
                .request(method, format!("{}{}", self.base, request.path))
                .bearer_auth(token.trim());
            if let Some(content_type) = request.content_type {
                builder = builder.header(reqwest::header::CONTENT_TYPE, content_type);
            }
            if let Some(body) = request.body {
                builder = builder.body(body);
            }
            let mut response = builder.send().await.map_err(|e| e.to_string())?;
            let status = response.status().as_u16();
            if response
                .content_length()
                .is_some_and(|len| len as usize > MAX_RESPONSE_BYTES)
            {
                return Err(format!(
                    "API response exceeds the {MAX_RESPONSE_BYTES}-byte limit"
                ));
            }
            // Bound the body even when the server lies about Content-Length.
            let mut body = Vec::new();
            while let Some(chunk) = response.chunk().await.map_err(|e| e.to_string())? {
                if body.len() + chunk.len() > MAX_RESPONSE_BYTES {
                    return Err(format!(
                        "API response exceeds the {MAX_RESPONSE_BYTES}-byte limit"
                    ));
                }
                body.extend_from_slice(&chunk);
            }
            Ok(HttpResponse { status, body })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct Fake {
        requests: Mutex<Vec<HttpRequest>>,
        responses: Mutex<Vec<HttpResponse>>,
    }

    impl Fake {
        fn new(responses: Vec<HttpResponse>) -> Arc<Self> {
            Arc::new(Self {
                requests: Mutex::new(Vec::new()),
                responses: Mutex::new(responses.into_iter().rev().collect()),
            })
        }
    }

    impl Transport for Fake {
        fn request<'a>(
            &'a self,
            request: HttpRequest,
        ) -> BoxFuture<'a, Result<HttpResponse, String>> {
            Box::pin(async move {
                self.requests.lock().unwrap().push(request);
                self.responses
                    .lock()
                    .unwrap()
                    .pop()
                    .ok_or_else(|| "no scripted response".to_string())
            })
        }
    }

    fn response(status: u16, body: &str) -> HttpResponse {
        HttpResponse {
            status,
            body: body.as_bytes().to_vec(),
        }
    }

    #[tokio::test]
    async fn get_list_create_patch_map_statuses_and_paths() {
        let fake = Fake::new(vec![
            response(
                200,
                r#"{"kind":"PersistentVolume","metadata":{"name":"p"}}"#,
            ),
            response(404, r#"{"message":"missing"}"#),
            response(200, r#"{"items":[{"a":1},{"b":2}]}"#),
            response(201, r#"{"metadata":{"name":"p"}}"#),
            response(409, r#"{"message":"exists"}"#),
            response(200, r#"{"metadata":{"finalizers":[]}}"#),
            response(200, r#"{"kind":"Status"}"#),
        ]);
        let client = Client::new(fake.clone());
        let pv = client
            .get("/api/v1/persistentvolumes/p")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(pv["kind"], "PersistentVolume");
        assert!(client
            .get("/api/v1/persistentvolumes/x")
            .await
            .unwrap()
            .is_none());
        let items = client.list("/api/v1/persistentvolumes").await.unwrap();
        assert_eq!(items.len(), 2);
        let created = client
            .create(
                "/api/v1/persistentvolumes",
                &serde_json::json!({"kind":"PersistentVolume"}),
            )
            .await
            .unwrap();
        assert_eq!(created["metadata"]["name"], "p");
        assert_eq!(
            client
                .create("/api/v1/persistentvolumes", &serde_json::json!({}))
                .await
                .unwrap_err(),
            ApiError::Conflict
        );
        let patched = client
            .patch(
                "/api/v1/persistentvolumes/p",
                &serde_json::json!({"metadata":{}}),
            )
            .await
            .unwrap();
        assert!(patched["metadata"].is_object());
        let requests = fake.requests.lock().unwrap();
        assert_eq!(requests[0].method, "GET");
        assert_eq!(requests[3].method, "POST");
        assert_eq!(requests[3].content_type, Some("application/json"));
        assert_eq!(requests[5].method, "PATCH");
        assert_eq!(
            requests[5].content_type,
            Some("application/merge-patch+json")
        );
        drop(requests);
        let deleted = client.delete("/api/v1/persistentvolumes/p").await.unwrap();
        assert!(deleted.is_some());
        assert_eq!(fake.requests.lock().unwrap()[6].method, "DELETE");
    }

    #[tokio::test]
    async fn list_follows_metadata_continue_with_bounded_pages() {
        let fake = Fake::new(vec![
            response(
                200,
                r#"{"items":[{"a":1}],"metadata":{"continue":"next-token"}}"#,
            ),
            response(200, r#"{"items":[{"b":2}],"metadata":{}}"#),
        ]);
        let client = Client::new(fake.clone());
        let items = client.list("/api/v1/persistentvolumes").await.unwrap();
        assert_eq!(items.len(), 2);
        let requests = fake.requests.lock().unwrap();
        assert!(
            requests[0].path.contains("limit=500"),
            "{}",
            requests[0].path
        );
        assert!(requests[1].path.contains("continue=next-token"));
    }

    #[test]
    fn path_helpers_percent_encode_segments() {
        assert_eq!(
            pv_path("dtfspvc.abcd1234"),
            "/api/v1/persistentvolumes/dtfspvc.abcd1234"
        );
        assert_eq!(
            pvc_path("ns", "a b"),
            "/api/v1/namespaces/ns/persistentvolumeclaims/a%20b"
        );
        assert_eq!(
            sc_path("dtfs/csidata"),
            "/apis/storage.k8s.io/v1/storageclasses/dtfs%2Fcsidata"
        );
    }
}
