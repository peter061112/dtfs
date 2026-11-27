//! Minimal DTFS server JSON-RPC client for the inline provisioner.
//!
//! The provisioner talks to the same authenticated `/api/v1/rpc` surface the
//! CSI driver uses (mkdir/stat/setattr/clone/remove_tree/fsync). It never goes
//! through CSI `CreateVolume`: the `.csidata` clone entry is the server-side
//! `clone` RPC with `source=snapshot:<name>`.

use crate::k8s::BoxFuture;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::time::Duration;

#[derive(Debug, Clone, PartialEq)]
pub struct DtfsError {
    pub code: i64,
    pub message: String,
}

impl std::fmt::Display for DtfsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "dtfs rpc error {}: {}", self.code, self.message)
    }
}

pub const ENOENT: i64 = 2;
pub const EEXIST: i64 = 17;
/// H7: a client-side deadline is distinct from an unreachable endpoint.
pub const DEADLINE_EXCEEDED: i64 = 4;
pub const UNAVAILABLE: i64 = 14;
/// H7: durable operations on 1M-file trees (snapshot clone, fsync,
/// remove_tree) legitimately outlive the 30 s metadata budget.
const LONG_RPC_TIMEOUT: Duration = Duration::from_secs(600);

/// RPC boundary; tests inject a fake server without HTTP.
pub trait DtfsRpc: Send + Sync {
    fn rpc<'a>(&'a self, op: &'a str, args: Value) -> BoxFuture<'a, Result<Value, DtfsError>>;
    /// H7: long-deadline variant; fakes inherit the short implementation.
    fn rpc_long<'a>(&'a self, op: &'a str, args: Value) -> BoxFuture<'a, Result<Value, DtfsError>> {
        self.rpc(op, args)
    }
}

pub struct HttpDtfsRpc {
    client: reqwest::Client,
    client_long: reqwest::Client,
    endpoint: String,
    token_file: PathBuf,
}

impl HttpDtfsRpc {
    pub fn new(endpoint: String, token_file: PathBuf) -> Result<Self, String> {
        if !(endpoint.starts_with("http://") || endpoint.starts_with("https://")) {
            return Err(format!("server endpoint must be http(s): {endpoint}"));
        }
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .connect_timeout(Duration::from_secs(5))
            .build()
            .map_err(|e| format!("build DTFS RPC client: {e}"))?;
        let client_long = reqwest::Client::builder()
            .timeout(LONG_RPC_TIMEOUT)
            .connect_timeout(Duration::from_secs(5))
            .build()
            .map_err(|e| format!("build DTFS RPC long client: {e}"))?;
        Ok(Self {
            client,
            client_long,
            endpoint,
            token_file,
        })
    }
    async fn send(
        &self,
        client: &reqwest::Client,
        op: &str,
        args: Value,
    ) -> Result<Value, DtfsError> {
        let token = std::fs::read_to_string(&self.token_file).map_err(|e| DtfsError {
            code: 5,
            message: format!("read DTFS token: {e}"),
        })?;
        let response = client
            .post(format!(
                "{}/api/v1/rpc",
                self.endpoint.trim_end_matches('/')
            ))
            .bearer_auth(token.trim())
            .json(&json!({"op": op, "args": args}))
            .send()
            .await
            .map_err(|e| map_transport_error(&e))?;
        let status = response.status().as_u16();
        let body = response.bytes().await.map_err(|e| DtfsError {
            code: if e.is_timeout() {
                DEADLINE_EXCEEDED
            } else {
                UNAVAILABLE
            },
            message: format!("read DTFS response: {e}"),
        })?;
        decode_response(status, &body)
    }
}

impl DtfsRpc for HttpDtfsRpc {
    fn rpc<'a>(&'a self, op: &'a str, args: Value) -> BoxFuture<'a, Result<Value, DtfsError>> {
        Box::pin(self.send(&self.client, op, args))
    }
    fn rpc_long<'a>(&'a self, op: &'a str, args: Value) -> BoxFuture<'a, Result<Value, DtfsError>> {
        Box::pin(self.send(&self.client_long, op, args))
    }
}

/// H7: classify transport failures so a client deadline is never reported as
/// "endpoint unreachable" and vice versa.
fn map_transport_error(e: &reqwest::Error) -> DtfsError {
    if e.is_timeout() {
        DtfsError {
            code: DEADLINE_EXCEEDED,
            message: "DTFS backend operation deadline exceeded".into(),
        }
    } else if e.is_connect() {
        DtfsError {
            code: UNAVAILABLE,
            message: "DTFS endpoint unreachable".into(),
        }
    } else {
        DtfsError {
            code: UNAVAILABLE,
            message: format!("DTFS endpoint error: {e}"),
        }
    }
}

fn decode_response(status: u16, body: &[u8]) -> Result<Value, DtfsError> {    let value: Value = serde_json::from_slice(body).map_err(|e| DtfsError {
        code: 5,
        message: format!("invalid DTFS response: {e}"),
    })?;
    if value["ok"] == true {
        return Ok(value["result"].clone());
    }
    let message = value["error"]["message"]
        .as_str()
        .unwrap_or("backend operation failed")
        .to_owned();
    let code = value["error"]["code"]
        .as_i64()
        .unwrap_or(if status == 401 { 13 } else { 5 });
    Err(DtfsError { code, message })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn response_decoding_maps_ok_and_errors() {
        assert_eq!(
            decode_response(200, br#"{"ok":true,"result":{"path":"/x"}}"#).unwrap()["path"],
            "/x"
        );
        let error = decode_response(
            200,
            br#"{"ok":false,"error":{"code":17,"message":"exists"}}"#,
        )
        .unwrap_err();
        assert_eq!(error.code, EEXIST);
        assert_eq!(error.message, "exists");
        let unauthorized = decode_response(401, br#"{"ok":false}"#).unwrap_err();
        assert_eq!(unauthorized.code, 13);
        assert_eq!(decode_response(200, b"not json").unwrap_err().code, 5);
    }

    #[tokio::test]
    async fn transport_errors_distinguish_deadline_from_unreachable() {
        use std::io::Read;
        // A listener that accepts and never answers -> client timeout.
        let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = silent.local_addr().unwrap();
        std::thread::spawn(move || {
            if let Ok((mut socket, _)) = silent.accept() {
                let mut buf = [0u8; 4096];
                let _ = socket.read(&mut buf);
                std::thread::sleep(std::time::Duration::from_secs(30));
            }
        });
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_millis(200))
            .build()
            .unwrap();
        let error = client
            .post(format!("http://{addr}/api/v1/rpc"))
            .json(&json!({"op": "status"}))
            .send()
            .await
            .expect_err("the silent server cannot answer");
        assert!(error.is_timeout(), "{error:?}");
        assert_eq!(map_transport_error(&error).code, DEADLINE_EXCEEDED);
        // A closed port -> connect error -> unavailable.
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_addr = closed.local_addr().unwrap();
        drop(closed);
        let error = client
            .post(format!("http://{closed_addr}/api/v1/rpc"))
            .json(&json!({"op": "status"}))
            .send()
            .await
            .expect_err("the closed port cannot connect");
        assert_eq!(map_transport_error(&error).code, UNAVAILABLE);
    }
}
