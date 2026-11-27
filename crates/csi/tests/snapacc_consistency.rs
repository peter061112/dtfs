//! Snapshot acceptance lane: CSI <-> server-API <-> CLI consistency for
//! snapshots and clones (UC-020 extension; matrix item 6).
//!
//! This is a NEW, non-frozen test target. It does not touch the frozen
//! dtfs_csi__* contract names; run it next to tests/csi/run-contract.sh via
//! tests/csi/run-snapacc-consistency.sh, which provides the same real
//! fixture (dtfs-server local_backend + real dtfs-csi over UDS).
//!
//! What it proves:
//!   1. CSI CreateSnapshot(name=S) yields snapshot id `snap-<sha256(S)>`,
//!      ready_to_use, and the SAME snapshot is immediately visible through
//!      the server's public RPC (the /api/v1/rpc `snapshots` call the CLI
//!      uses) with matching path/created time and durable=true.
//!   2. `dtfs snapshot list` (real CLI binary over the same endpoint) prints
//!      that snapshot with identical name/path/created_ns.
//!   3. CreateVolume from the CSI snapshot restores the point-in-time bytes;
//!      later writes to the source volume do not leak into the restore.
//!   4. CSI DeleteSnapshot removes it from both the CSI ListSnapshots surface
//!      and the server RPC/CLI surface.
//!
//! Environment (set by run-snapacc-consistency.sh):
//!   DTFS_CSI_TEST_SOCKET, DTFS_TEST_ENDPOINT, DTFS_TEST_TOKEN_FILE,
//!   DTFS_CLIENT_BINARY (path to the dtfs CLI built from the same tree).
#![allow(non_snake_case)]
use dtfs_csi::csi::*;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    path::PathBuf,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tonic::transport::{Channel, Endpoint};
use tower::service_fn;

async fn channel() -> Channel {
    let path = PathBuf::from(
        std::env::var("DTFS_CSI_TEST_SOCKET")
            .expect("DTFS_CSI_TEST_SOCKET required (run via run-snapacc-consistency.sh)"),
    );
    Endpoint::try_from("http://localhost")
        .unwrap()
        .connect_with_connector(service_fn(move |_| {
            tokio::net::UnixStream::connect(path.clone())
        }))
        .await
        .expect("real CSI socket unavailable")
}

fn name(prefix: &str) -> String {
    format!(
        "snapacc-{prefix}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    )
}

fn mount_capability() -> VolumeCapability {
    VolumeCapability {
        access_type: Some(volume_capability::AccessType::Mount(Default::default())),
        access_mode: Some(volume_capability::AccessMode { mode: 5 }),
    }
}

fn snapshot_id_of(name: &str) -> String {
    format!("snap-{:x}", Sha256::digest(name.as_bytes()))
}

fn backend_auth() -> (String, String) {
    let endpoint = std::env::var("DTFS_TEST_ENDPOINT")
        .expect("DTFS_TEST_ENDPOINT required for backend readback");
    let token_file = std::env::var("DTFS_TEST_TOKEN_FILE")
        .expect("DTFS_TEST_TOKEN_FILE required for backend readback");
    let token = std::fs::read_to_string(token_file)
        .expect("token file readable")
        .trim()
        .to_owned();
    assert!(!token.is_empty(), "token file must not be empty");
    (endpoint, token)
}

fn backend_client() -> reqwest::Client {
    use std::sync::OnceLock;
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    CLIENT
        .get_or_init(|| {
            reqwest::Client::builder()
                .timeout(Duration::from_secs(15))
                .build()
                .expect("reqwest client")
        })
        .clone()
}

async fn backend(op: &str, args: Value) -> Value {
    let (endpoint, token) = backend_auth();
    let response = backend_client()
        .post(format!("{}/api/v1/rpc", endpoint.trim_end_matches('/')))
        .bearer_auth(&token)
        .json(&json!({"op": op, "args": args}))
        .send()
        .await
        .expect("dtfs-server HTTP unreachable (fixture setup failure)");
    assert_ne!(response.status().as_u16(), 401, "fixture token rejected");
    let value: Value = response.json().await.expect("backend JSON");
    assert_eq!(value["ok"], true, "backend {op} failed: {value}");
    value["result"].clone()
}

fn b64_encode(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if chunk.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    out
}

fn b64_decode(s: &str) -> Vec<u8> {
    fn val(c: u8) -> u32 {
        match c {
            b'A'..=b'Z' => (c - b'A') as u32,
            b'a'..=b'z' => (c - b'a') as u32 + 26,
            b'0'..=b'9' => (c - b'0') as u32 + 52,
            b'+' => 62,
            b'/' => 63,
            _ => panic!("invalid base64 char {c}"),
        }
    }
    let bytes = s.trim_end_matches('=').as_bytes();
    let mut out = Vec::new();
    for chunk in bytes.chunks(4) {
        let n = (val(chunk[0]) << 18)
            | (val(chunk[1]) << 12)
            | (chunk.get(2).map(|c| val(*c) << 6).unwrap_or(0))
            | (chunk.get(3).map(|c| val(*c)).unwrap_or(0));
        out.push((n >> 16) as u8);
        if chunk.len() > 2 {
            out.push((n >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(n as u8);
        }
    }
    out
}

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// Run the real CLI binary and return its stdout JSON (op result).
fn cli_json(args: &[&str]) -> Value {
    let bin = std::env::var("DTFS_CLIENT_BINARY")
        .expect("DTFS_CLIENT_BINARY required for CLI consistency check");
    let (endpoint, token) = backend_auth();
    let token_file = std::env::var("DTFS_TEST_TOKEN_FILE").unwrap();
    let mut cmd = String::new();
    cmd.push_str(&shell_quote(&bin));
    for a in args {
        cmd.push(' ');
        cmd.push_str(&shell_quote(a));
    }
    cmd.push_str(" --endpoint ");
    cmd.push_str(&shell_quote(&endpoint));
    cmd.push_str(" --token-file ");
    cmd.push_str(&shell_quote(&token_file));
    let out = std::process::Command::new("bash")
        .arg("-c")
        .arg(&cmd)
        .env("DTFS_RPC_TOKEN", &token)
        .output()
        .expect("CLI binary runs");
    assert!(
        out.status.success(),
        "CLI failed: {cmd}\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "CLI stdout not JSON ({e}): {}",
            String::from_utf8_lossy(&out.stdout)
        )
    })
}

#[tokio::test]
async fn snapacc_csi_cli_api_consistency() {
    let mut c = controller_client::ControllerClient::new(channel().await);

    // ---- source volume with published content ------------------------------
    let vol_req = |n: String, src: Option<VolumeContentSource>| CreateVolumeRequest {
        name: n,
        capacity_range: Some(CapacityRange {
            required_bytes: 1 << 20,
            limit_bytes: 4 << 20,
        }),
        volume_capabilities: vec![mount_capability()],
        volume_content_source: src,
        ..Default::default()
    };
    let source = c
        .create_volume(vol_req(name("co-src"), None))
        .await
        .unwrap()
        .into_inner()
        .volume
        .unwrap();
    let src_path = format!("/volumes/{}", source.volume_id);
    let file = format!("{src_path}/data.bin");
    let original: Vec<u8> = (0..131072u32).map(|i| (i % 251) as u8).collect();
    backend("create", json!({"path": file})).await;
    backend(
        "write",
        json!({"path": file, "offset": 0, "data": b64_encode(&original)}),
    )
    .await;
    backend("fsync", json!({"path": file})).await;

    // ---- CSI create snapshot ----------------------------------------------
    let snap_name = name("co-snap");
    let sid = snapshot_id_of(&snap_name);
    let snap = c
        .create_snapshot(CreateSnapshotRequest {
            source_volume_id: source.volume_id.clone(),
            name: snap_name.clone(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner()
        .snapshot
        .unwrap();
    assert_eq!(snap.snapshot_id, sid, "snapshot id derivation must match CLI/API name");
    assert!(snap.ready_to_use, "CSI snapshot must be ready_to_use");
    assert_eq!(snap.source_volume_id, source.volume_id);

    // ---- API surface: same snapshot via public RPC -------------------------
    let api_rows = backend("snapshots", json!({})).await;
    let api_row = api_rows
        .as_array()
        .expect("snapshots array")
        .iter()
        .find(|r| r["name"] == sid)
        .unwrap_or_else(|| panic!("CSI snapshot {sid} not visible via API: {api_rows}"));
    assert_eq!(api_row["path"], src_path, "API snapshot path must be the volume root");
    assert_eq!(api_row["durable"], true, "API must report durable snapshot");
    let api_created_ns = api_row["created_ns"].as_u64().expect("created_ns");
    let csi_created_s = snap.creation_time.unwrap_or_default().seconds as u64;
    assert!(
        api_created_ns / 1_000_000_000 + 2 >= csi_created_s
            && csi_created_s + 2 >= api_created_ns / 1_000_000_000,
        "created time mismatch api={api_created_ns} csi={csi_created_s}"
    );

    // ---- CLI surface: `dtfs snapshot list` ---------------------------------
    let cli_rows = cli_json(&["snapshot", "list"]);
    let cli_row = cli_rows
        .as_array()
        .expect("CLI snapshot list array")
        .iter()
        .find(|r| r["name"] == sid)
        .unwrap_or_else(|| panic!("CSI snapshot {sid} not visible via CLI: {cli_rows}"));
    assert_eq!(cli_row["path"], api_row["path"], "CLI path must equal API path");
    assert_eq!(
        cli_row["created_ns"], api_row["created_ns"],
        "CLI created_ns must equal API created_ns"
    );

    // ---- restore from snapshot: content equals point-in-time --------------
    let restored = c
        .create_volume(vol_req(
            name("co-restore"),
            Some(VolumeContentSource {
                r#type: Some(volume_content_source::Type::Snapshot(
                    volume_content_source::SnapshotSource {
                        snapshot_id: sid.clone(),
                    },
                )),
            }),
        ))
        .await
        .unwrap()
        .into_inner()
        .volume
        .unwrap();
    let restored_file = format!("/volumes/{}/data.bin", restored.volume_id);
    let read_noop = backend("stat", json!({"path": restored_file})).await;
    let size = read_noop["size"].as_u64().unwrap() as usize;
    let restored_bytes = backend(
        "read",
        json!({"path": restored_file, "offset": 0, "size": size}),
    )
    .await;
    assert_eq!(
        b64_decode(restored_bytes["data"].as_str().unwrap()),
        original,
        "snapshot restore content must equal the point-in-time bytes"
    );

    // Source writes after the snapshot must not leak into the restore.
    let changed: Vec<u8> = original.iter().map(|b| b.wrapping_add(1)).collect();
    backend(
        "write",
        json!({"path": file, "offset": 0, "data": b64_encode(&changed)}),
    )
    .await;
    backend("fsync", json!({"path": file})).await;
    let after = backend(
        "read",
        json!({"path": restored_file, "offset": 0, "size": size}),
    )
    .await;
    assert_eq!(
        b64_decode(after["data"].as_str().unwrap()),
        original,
        "writes to the source volume must not leak into the snapshot restore"
    );

    // ---- CSI delete snapshot: gone from CSI, API and CLI -------------------
    c.delete_snapshot(DeleteSnapshotRequest {
        snapshot_id: sid.clone(),
        secrets: Default::default(),
    })
    .await
    .unwrap();
    let listed = c
        .list_snapshots(ListSnapshotsRequest {
            snapshot_id: sid.clone(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner()
        .entries;
    assert!(listed.is_empty(), "deleted snapshot must vanish from CSI list");
    let api_after = backend("snapshots", json!({})).await;
    assert!(
        !api_after
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["name"] == sid),
        "deleted snapshot must vanish from the API list"
    );
    let cli_after = cli_json(&["snapshot", "list"]);
    assert!(
        !cli_after
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["name"] == sid),
        "deleted snapshot must vanish from the CLI list"
    );

    // ---- cleanup -----------------------------------------------------------
    for vol in [restored.volume_id, source.volume_id] {
        let _ = c
            .delete_volume(DeleteVolumeRequest {
                volume_id: vol,
                secrets: Default::default(),
            })
            .await;
    }
}
