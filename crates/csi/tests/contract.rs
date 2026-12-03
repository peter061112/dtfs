//! UC-020 CSI contract suite: real dtfs-csi controller/identity over a real UDS
//! endpoint, backed by a real dtfs-server (local_backend fixture).
//! No mocks of the system under test. No skip fallback: absent environment is a
//! setup failure, never a green test.
//!
//! Frozen test names (tests/manifests/acceptance.json, byte-exact) covered by
//! this file: dtfs_csi__lifecycle, dtfs_csi__capabilities,
//! dtfs_csi__clone_snapshot, dtfs_csi__params, dtfs_csi__expand_reclaim.
//! The frozen set also includes dtfs_csi__rwx (UC-020 A6), which this file
//! intentionally does NOT implement: it needs multi-node FUSE/kernel mounts
//! and a real kubelet (dedicated acceptance lane).
//!
//! Scope: CSI gRPC control-plane contract only. Stage/Publish mount flows, FUSE
//! or kernel mounts, RWX multi-node and kubelet restart behaviour need exclusive
//! nodes with real mounts and are intentionally absent from this suite.
//!
//! Environment (provided by tests/csi/run-contract.sh):
//! - DTFS_CSI_TEST_SOCKET: absolute UDS path of the running dtfs-csi.
//! - DTFS_TEST_ENDPOINT:   dtfs-server base URL (data-side effect readback).
//! - DTFS_TEST_TOKEN_FILE: bearer token file accepted by dtfs-server.
// Frozen acceptance names use `__` separators; they are contract identifiers.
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

// ---- shared fixture helpers (lifecycle.rs channel()/name() pattern) ----

async fn channel() -> Channel {
    let path = PathBuf::from(
        std::env::var("DTFS_CSI_TEST_SOCKET")
            .expect("DTFS_CSI_TEST_SOCKET required for real CSI integration"),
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
        "acceptance-{prefix}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    )
}
fn mount_capability() -> VolumeCapability {
    mount_capability_mode(5)
}
fn mount_capability_mode(mode: i32) -> VolumeCapability {
    VolumeCapability {
        access_type: Some(volume_capability::AccessType::Mount(Default::default())),
        access_mode: Some(volume_capability::AccessMode { mode }),
    }
}
fn block_capability() -> VolumeCapability {
    VolumeCapability {
        access_type: Some(volume_capability::AccessType::Block(Default::default())),
        access_mode: Some(volume_capability::AccessMode { mode: 1 }),
    }
}
/// Mirrors the driver id derivation: `vol-` + lowercase sha256 hex of the name.
fn volume_id_of(name: &str) -> String {
    format!("vol-{:x}", Sha256::digest(name.as_bytes()))
}
/// Mirrors the driver id derivation: `snap-` + lowercase sha256 hex of the name.
fn snapshot_id_of(name: &str) -> String {
    format!("snap-{:x}", Sha256::digest(name.as_bytes()))
}

// ---- dtfs-server data channel (readback of observable side effects) ----
// The suite verifies the CSI contract's data effects (content, quota, list
// limits) through the same authenticated dtfs-server RPC surface the driver
// uses. This is a verification channel, never the system under test.

const ENOENT: i64 = 2;
const EDQUOT: i64 = 122;
const EOVERFLOW: i64 = 75;

#[derive(Debug)]
struct BackendError {
    code: i64,
    #[allow(dead_code)]
    message: String,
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
async fn backend(op: &str, args: Value) -> Result<Value, BackendError> {
    let (endpoint, token) = backend_auth();
    let response = backend_client()
        .post(format!("{}/api/v1/rpc", endpoint.trim_end_matches('/')))
        .bearer_auth(&token)
        .json(&json!({"op": op, "args": args}))
        .send()
        .await
        .expect("dtfs-server HTTP unreachable (fixture setup failure)");
    assert_ne!(
        response.status().as_u16(),
        401,
        "fixture token rejected by dtfs-server (fixture setup failure)"
    );
    let value: Value = response
        .json()
        .await
        .expect("invalid backend JSON (fixture setup failure)");
    if value["ok"] == true {
        Ok(value["result"].clone())
    } else {
        Err(BackendError {
            code: value["error"]["code"].as_i64().unwrap_or(-1),
            message: value["error"]["message"].as_str().unwrap_or("").into(),
        })
    }
}
async fn backend_ok(op: &str, args: Value) -> Value {
    match backend(op, args).await {
        Ok(v) => v,
        Err(e) => panic!("backend {op} failed: {e:?}"),
    }
}
async fn backend_err_code(op: &str, args: Value) -> i64 {
    match backend(op, args).await {
        Ok(v) => panic!("backend {op} unexpectedly succeeded: {v}"),
        Err(e) => e.code,
    }
}

// Minimal standard base64 (the server RPC encodes payloads with STANDARD).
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
        out.push(if chunk.len() > 1 {
            T[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            T[n as usize & 63] as char
        } else {
            '='
        });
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
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    for chunk in bytes.chunks(4) {
        let n = (val(chunk[0]) << 18)
            | (val(chunk[1]) << 12)
            | (if chunk.len() > 2 && chunk[2] != b'=' {
                val(chunk[2]) << 6
            } else {
                0
            })
            | (if chunk.len() > 3 && chunk[3] != b'=' {
                val(chunk[3])
            } else {
                0
            });
        out.push((n >> 16) as u8);
        if chunk.len() > 2 && chunk[2] != b'=' {
            out.push((n >> 8) as u8);
        }
        if chunk.len() > 3 && chunk[3] != b'=' {
            out.push(n as u8);
        }
    }
    out
}

async fn create_file(path: &str) {
    backend_ok("create", json!({"path": path})).await;
}
async fn write_file(path: &str, data: &[u8]) {
    backend_ok("write", json!({"path": path, "offset": 0, "data": b64_encode(data)})).await;
    backend_ok("fsync", json!({"path": path})).await;
}
async fn read_file(path: &str) -> Vec<u8> {
    let stat = backend_ok("stat", json!({"path": path})).await;
    let size = stat["size"].as_u64().expect("stat size") as usize;
    if size == 0 {
        return Vec::new();
    }
    let result = backend_ok("read", json!({"path": path, "offset": 0, "size": size})).await;
    b64_decode(result["data"].as_str().expect("read data"))
}
fn payload(marker: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| marker.wrapping_add((i % 251) as u8)).collect()
}

// ---- frozen test: dtfs_csi__lifecycle (UC-020 A1, control-plane part) ----

#[tokio::test]
async fn dtfs_csi__lifecycle() {
    let mut identity = identity_client::IdentityClient::new(channel().await);
    let info = identity
        .get_plugin_info(GetPluginInfoRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(info.name, "csi.dtfs.io");
    assert!(!info.vendor_version.is_empty());
    assert_eq!(
        identity.probe(ProbeRequest {}).await.unwrap().into_inner().ready,
        Some(true)
    );

    let mut c = controller_client::ControllerClient::new(channel().await);

    // ControllerGetCapabilities must equal the implemented RPC set exactly.
    let caps = c
        .controller_get_capabilities(ControllerGetCapabilitiesRequest {})
        .await
        .unwrap()
        .into_inner()
        .capabilities;
    let advertised: Vec<i32> = caps
        .iter()
        .map(|cap| match &cap.r#type {
            Some(controller_service_capability::Type::Rpc(rpc)) => rpc.r#type,
            other => panic!("unexpected controller capability {other:?}"),
        })
        .collect();
    assert_eq!(
        advertised, vec![1, 3, 4, 5, 6, 7, 9],
        "advertised controller RPCs must be CREATE_DELETE_VOLUME, LIST_VOLUMES, GET_CAPACITY, \
         CREATE_DELETE_SNAPSHOT, LIST_SNAPSHOTS, CLONE_VOLUME, EXPAND_VOLUME"
    );

    // CreateVolume idempotent replay: same parameters -> same id and capacity.
    let create = CreateVolumeRequest {
        name: name("volume"),
        capacity_range: Some(CapacityRange {
            required_bytes: 1 << 20,
            limit_bytes: 2 << 20,
        }),
        volume_capabilities: vec![mount_capability()],
        ..Default::default()
    };
    let first = c
        .create_volume(create.clone())
        .await
        .unwrap()
        .into_inner()
        .volume
        .unwrap();
    let replay = c
        .create_volume(create.clone())
        .await
        .unwrap()
        .into_inner()
        .volume
        .unwrap();
    assert_eq!(first.volume_id, replay.volume_id);
    assert_eq!(first.capacity_bytes, 1 << 20);
    assert_eq!(replay.capacity_bytes, 1 << 20);

    // Same name with different parameters or capacity -> AlreadyExists.
    let mut different_params = create.clone();
    different_params
        .parameters
        .insert("cache_bytes".into(), "10000".into());
    assert_eq!(
        c.create_volume(different_params).await.unwrap_err().code(),
        tonic::Code::AlreadyExists
    );
    let mut different_capacity = create;
    different_capacity.capacity_range = Some(CapacityRange {
        required_bytes: 2 << 20,
        limit_bytes: 4 << 20,
    });
    assert_eq!(
        c.create_volume(different_capacity).await.unwrap_err().code(),
        tonic::Code::AlreadyExists
    );

    // A backend directory at the deterministic target without a registry record
    // must be refused, never adopted.
    let orphan_name = name("orphan");
    let orphan_vid = volume_id_of(&orphan_name);
    let orphan_path = format!("/volumes/{orphan_vid}");
    backend_ok("mkdir", json!({"path": orphan_path})).await;
    assert_eq!(
        c.create_volume(CreateVolumeRequest {
            name: orphan_name,
            capacity_range: Some(CapacityRange {
                required_bytes: 1 << 20,
                limit_bytes: 0
            }),
            volume_capabilities: vec![mount_capability()],
            ..Default::default()
        })
        .await
        .unwrap_err()
        .code(),
        tonic::Code::AlreadyExists
    );
    backend_ok("remove_tree", json!({"path": orphan_path})).await;

    // CreateSnapshot idempotent replay + name collision across sources.
    let snap_name = name("snapshot");
    let snap = c
        .create_snapshot(CreateSnapshotRequest {
            source_volume_id: first.volume_id.clone(),
            name: snap_name.clone(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner()
        .snapshot
        .unwrap();
    let snap_replay = c
        .create_snapshot(CreateSnapshotRequest {
            source_volume_id: first.volume_id.clone(),
            name: snap_name.clone(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner()
        .snapshot
        .unwrap();
    assert_eq!(snap.snapshot_id, snap_replay.snapshot_id);
    let other = c
        .create_volume(CreateVolumeRequest {
            name: name("volume"),
            capacity_range: Some(CapacityRange {
                required_bytes: 1 << 20,
                limit_bytes: 0
            }),
            volume_capabilities: vec![mount_capability()],
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner()
        .volume
        .unwrap();
    assert_eq!(
        c.create_snapshot(CreateSnapshotRequest {
            source_volume_id: other.volume_id.clone(),
            name: snap_name,
            ..Default::default()
        })
        .await
        .unwrap_err()
        .code(),
        tonic::Code::AlreadyExists
    );

    // Advertised RPCs must actually answer (capability <-> RPC consistency).
    let listed = c
        .list_volumes(ListVolumesRequest {
            max_entries: 1000,
            starting_token: String::new(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert!(
        listed
            .entries
            .iter()
            .any(|e| e.volume.as_ref().map(|v| v.volume_id.as_str())
                == Some(first.volume_id.as_str())),
        "LIST_VOLUMES must return the provisioned volume"
    );
    let capacity = c
        .get_capacity(GetCapacityRequest {
            volume_capabilities: vec![mount_capability()],
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert!(capacity.available_capacity > 0);
    let snaps = c
        .list_snapshots(ListSnapshotsRequest {
            source_volume_id: first.volume_id.clone(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert!(snaps.entries.iter().any(|e| e
        .snapshot
        .as_ref()
        .map(|s| s.snapshot_id.as_str())
        == Some(snap.snapshot_id.as_str())));
    let clone = c
        .create_volume(CreateVolumeRequest {
            name: name("clone"),
            capacity_range: Some(CapacityRange {
                required_bytes: 1 << 20,
                limit_bytes: 0
            }),
            volume_capabilities: vec![mount_capability()],
            volume_content_source: Some(VolumeContentSource {
                r#type: Some(volume_content_source::Type::Volume(
                    volume_content_source::VolumeSource {
                        volume_id: first.volume_id.clone(),
                    },
                )),
            }),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner()
        .volume
        .unwrap();
    assert_ne!(clone.volume_id, first.volume_id);
    let expanded = c
        .controller_expand_volume(ControllerExpandVolumeRequest {
            volume_id: first.volume_id.clone(),
            capacity_range: Some(CapacityRange {
                required_bytes: 2 << 20,
                limit_bytes: 4 << 20,
            }),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(expanded.capacity_bytes, 2 << 20);
    assert!(!expanded.node_expansion_required);

    // Unadvertised RPCs must refuse with Unimplemented, matching the
    // capability list (network filesystem has no attach/modify surface).
    assert_eq!(
        c.controller_publish_volume(ControllerPublishVolumeRequest {
            volume_id: first.volume_id.clone(),
            ..Default::default()
        })
        .await
        .unwrap_err()
        .code(),
        tonic::Code::Unimplemented
    );
    assert_eq!(
        c.controller_unpublish_volume(ControllerUnpublishVolumeRequest {
            volume_id: first.volume_id.clone(),
            ..Default::default()
        })
        .await
        .unwrap_err()
        .code(),
        tonic::Code::Unimplemented
    );
    assert_eq!(
        c.controller_get_volume(ControllerGetVolumeRequest {
            volume_id: first.volume_id.clone(),
            ..Default::default()
        })
        .await
        .unwrap_err()
        .code(),
        tonic::Code::Unimplemented
    );
    assert_eq!(
        c.controller_modify_volume(ControllerModifyVolumeRequest {
            volume_id: first.volume_id.clone(),
            ..Default::default()
        })
        .await
        .unwrap_err()
        .code(),
        tonic::Code::Unimplemented
    );

    // DeleteVolume / DeleteSnapshot idempotent, including unknown ids.
    c.delete_snapshot(DeleteSnapshotRequest {
        snapshot_id: snap.snapshot_id.clone(),
        ..Default::default()
    })
    .await
    .unwrap();
    c.delete_snapshot(DeleteSnapshotRequest {
        snapshot_id: snap.snapshot_id,
        ..Default::default()
    })
    .await
    .unwrap();
    for v in [&first.volume_id, &other.volume_id, &clone.volume_id] {
        let delete = DeleteVolumeRequest {
            volume_id: v.clone(),
            ..Default::default()
        };
        c.delete_volume(delete.clone()).await.unwrap();
        c.delete_volume(delete).await.unwrap();
    }
    c.delete_volume(DeleteVolumeRequest {
        volume_id: format!("vol-{}", "0".repeat(64)),
        ..Default::default()
    })
    .await
    .unwrap();
}

// ---- frozen test: dtfs_csi__capabilities (UC-020 A2, control-plane part) ----

#[tokio::test]
async fn dtfs_csi__capabilities() {
    let mut identity = identity_client::IdentityClient::new(channel().await);
    let plugin_caps = identity
        .get_plugin_capabilities(GetPluginCapabilitiesRequest {})
        .await
        .unwrap()
        .into_inner()
        .capabilities;
    assert_eq!(plugin_caps.len(), 1, "exactly one plugin capability");
    match &plugin_caps[0].r#type {
        Some(plugin_capability::Type::Service(service)) => assert_eq!(service.r#type, 1),
        other => panic!("unexpected plugin capability {other:?}"),
    }

    let mut c = controller_client::ControllerClient::new(channel().await);
    let rejected = |name: String, caps: Vec<VolumeCapability>| CreateVolumeRequest {
        name,
        capacity_range: Some(CapacityRange {
            required_bytes: 1 << 20,
            limit_bytes: 2 << 20,
        }),
        volume_capabilities: caps,
        ..Default::default()
    };

    // Empty capabilities must be rejected.
    assert_eq!(
        c.create_volume(rejected(name("cap-empty"), vec![]))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::InvalidArgument
    );
    // Unsupported block mode must be rejected.
    assert_eq!(
        c.create_volume(rejected(name("cap-block"), vec![block_capability()]))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::InvalidArgument
    );
    // mount_flags must be rejected (driver parameters carry tuning).
    let mut flagged = mount_capability();
    if let Some(volume_capability::AccessType::Mount(ref mut m)) = flagged.access_type {
        m.mount_flags = vec!["ro".into()];
    }
    assert_eq!(
        c.create_volume(rejected(name("cap-flags"), vec![flagged]))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::InvalidArgument
    );
    // Foreign filesystem types must be rejected.
    let mut ext4 = mount_capability();
    if let Some(volume_capability::AccessType::Mount(ref mut m)) = ext4.access_type {
        m.fs_type = "ext4".into();
    }
    assert_eq!(
        c.create_volume(rejected(name("cap-fstype"), vec![ext4]))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::InvalidArgument
    );
    // Valid decimal volume_mount_group (fsGroup) must be accepted (VOLUME_MOUNT_GROUP).
    let mut grouped = mount_capability();
    if let Some(volume_capability::AccessType::Mount(ref mut m)) = grouped.access_type {
        m.volume_mount_group = "3000".into();
    }
    assert!(
        c.create_volume(rejected(name("cap-group-ok"), vec![grouped]))
            .await
            .is_ok(),
        "valid decimal volume_mount_group must be accepted"
    );
    // Invalid volume_mount_group values must be rejected with InvalidArgument.
    for bad_group in ["not-a-gid", "-1", "+1000", "4294967296", "1000 "] {
        let mut bad_grouped = mount_capability();
        if let Some(volume_capability::AccessType::Mount(ref mut m)) = bad_grouped.access_type {
            m.volume_mount_group = bad_group.into();
        }
        assert_eq!(
            c.create_volume(rejected(name(&format!("cap-group-bad-{bad_group}")), vec![bad_grouped]))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument,
            "invalid volume_mount_group {bad_group:?} must be rejected"
        );
    }
    // Access modes outside 1..=5 must be rejected.
    for mode in [0, 6, 99] {
        assert_eq!(
            c.create_volume(rejected(name("cap-mode"), vec![mount_capability_mode(mode)]))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument,
            "access mode {mode} must be rejected"
        );
    }

    // A supported access mode (single-node writer) must be accepted.
    let accepted = c
        .create_volume(rejected(name("cap-ok"), vec![mount_capability_mode(1)]))
        .await
        .unwrap()
        .into_inner()
        .volume
        .unwrap();

    // ValidateVolumeCapabilities: mount caps confirm; block and empty caps come
    // back unconfirmed with a message instead of an error; unknown id NotFound.
    let validate = |volume_id: String, caps: Vec<VolumeCapability>| {
        ValidateVolumeCapabilitiesRequest {
            volume_id,
            volume_capabilities: caps,
            ..Default::default()
        }
    };
    let confirmed = c
        .validate_volume_capabilities(validate(
            accepted.volume_id.clone(),
            vec![mount_capability()],
        ))
        .await
        .unwrap()
        .into_inner();
    assert!(confirmed.confirmed.is_some());
    assert_eq!(confirmed.message, "");
    for caps in [vec![block_capability()]] {
        let unconfirmed = c
            .validate_volume_capabilities(validate(accepted.volume_id.clone(), caps))
            .await
            .unwrap()
            .into_inner();
        assert!(unconfirmed.confirmed.is_none());
        assert!(
            !unconfirmed.message.is_empty(),
            "unconfirmed capabilities must carry a rejection message"
        );
    }
    // 2026-11-20: volume_capabilities is a REQUIRED request field (CSI spec)
    // and an empty list is INVALID_ARGUMENT — csi-sanity v5.6.0 enforces the
    // same expectation. The unsupported-but-nonempty form above keeps the
    // confirmed=null + message shape.
    assert_eq!(
        c.validate_volume_capabilities(validate(accepted.volume_id.clone(), vec![]))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::InvalidArgument
    );
    assert_eq!(
        c.validate_volume_capabilities(validate(
            format!("vol-{}", "0".repeat(64)),
            vec![mount_capability()]
        ))
        .await
        .unwrap_err()
        .code(),
        tonic::Code::NotFound
    );

    c.delete_volume(DeleteVolumeRequest {
        volume_id: accepted.volume_id,
        ..Default::default()
    })
    .await
    .unwrap();
}

// ---- frozen test: dtfs_csi__clone_snapshot (UC-020 A3, control-plane part) ----

#[tokio::test]
async fn dtfs_csi__clone_snapshot() {
    let mut c = controller_client::ControllerClient::new(channel().await);
    let create = |name: String, source: Option<VolumeContentSource>| CreateVolumeRequest {
        name,
        capacity_range: Some(CapacityRange {
            required_bytes: 1 << 20,
            limit_bytes: 2 << 20,
        }),
        volume_capabilities: vec![mount_capability()],
        volume_content_source: source,
        ..Default::default()
    };
    let source = c
        .create_volume(create(name("cs-src"), None))
        .await
        .unwrap()
        .into_inner()
        .volume
        .unwrap();
    let src_path = format!("/volumes/{}", source.volume_id);
    let file = format!("{src_path}/payload.bin");
    let c1 = payload(0xA0, 4096);
    create_file(&file).await;
    write_file(&file, &c1).await;

    // Volume clone: content identical, provenance recorded, write isolation.
    let clone = c
        .create_volume(create(
            name("cs-clone"),
            Some(VolumeContentSource {
                r#type: Some(volume_content_source::Type::Volume(
                    volume_content_source::VolumeSource {
                        volume_id: source.volume_id.clone(),
                    },
                )),
            }),
        ))
        .await
        .unwrap()
        .into_inner()
        .volume
        .unwrap();
    assert_ne!(clone.volume_id, source.volume_id);
    match clone.content_source.as_ref().map(|s| s.r#type.as_ref()) {
        Some(Some(volume_content_source::Type::Volume(v))) => {
            assert_eq!(v.volume_id, source.volume_id)
        }
        other => panic!("clone must record its volume provenance, got {other:?}"),
    }
    let clone_file = format!("/volumes/{}/payload.bin", clone.volume_id);
    assert_eq!(read_file(&clone_file).await, c1, "clone content must match source");

    let c2 = payload(0xB1, 4096);
    write_file(&file, &c2).await;
    assert_eq!(
        read_file(&clone_file).await,
        c1,
        "writes to the source must not leak into the clone"
    );
    let c3 = payload(0xC2, 4096);
    write_file(&clone_file, &c3).await;
    assert_eq!(
        read_file(&file).await,
        c2,
        "writes to the clone must not leak into the source"
    );

    // Snapshot restore: point-in-time content, readyToUse per implementation
    // contract (a snapshot record exists only after the backend confirmed
    // durability; non-durable creation fails instead of exposing ready=false).
    // The durable gate is upstream of record creation: a snapshot from a
    // missing source must be refused and leave no record behind.
    let missing_name = name("cs-snap-missing");
    assert_eq!(
        c.create_snapshot(CreateSnapshotRequest {
            source_volume_id: format!("vol-{}", "0".repeat(64)),
            name: missing_name.clone(),
            ..Default::default()
        })
        .await
        .unwrap_err()
        .code(),
        tonic::Code::NotFound
    );
    let missing_listed = c
        .list_snapshots(ListSnapshotsRequest {
            snapshot_id: snapshot_id_of(&missing_name),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner()
        .entries;
    assert!(
        missing_listed.is_empty(),
        "a refused snapshot must leave no record"
    );
    let snap_name = name("cs-snap");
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
    assert_eq!(snap.source_volume_id, source.volume_id);
    assert!(
        snap.ready_to_use,
        "implementation contract: snapshots are recorded only after durable \
         confirmation, so every returned snapshot is ready"
    );
    // By-id readback (ListSnapshots is the only get surface in csi.v1) must
    // echo the create response exactly.
    let listed = c
        .list_snapshots(ListSnapshotsRequest {
            snapshot_id: snap.snapshot_id.clone(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner()
        .entries;
    let listed_snap = listed
        .first()
        .and_then(|e| e.snapshot.as_ref())
        .expect("snapshot must be listed");
    assert_eq!(
        listed_snap, &snap,
        "ListSnapshots get-by-id must match the create response exactly"
    );

    // Mutating the source after the snapshot must not change the restore.
    let c4 = payload(0xD3, 4096);
    write_file(&file, &c4).await;
    let restore = c
        .create_volume(create(
            name("cs-restore"),
            Some(VolumeContentSource {
                r#type: Some(volume_content_source::Type::Snapshot(
                    volume_content_source::SnapshotSource {
                        snapshot_id: snap.snapshot_id.clone(),
                    },
                )),
            }),
        ))
        .await
        .unwrap()
        .into_inner()
        .volume
        .unwrap();
    match restore.content_source.as_ref().map(|s| s.r#type.as_ref()) {
        Some(Some(volume_content_source::Type::Snapshot(s))) => {
            assert_eq!(s.snapshot_id, snap.snapshot_id)
        }
        other => panic!("restore must record its snapshot provenance, got {other:?}"),
    }
    let restore_file = format!("/volumes/{}/payload.bin", restore.volume_id);
    assert_eq!(
        read_file(&restore_file).await,
        c2,
        "snapshot restore must return the point-in-time content, not later writes"
    );

    // Deleting the snapshot keeps restored volumes intact and blocks new restores.
    c.delete_snapshot(DeleteSnapshotRequest {
        snapshot_id: snap.snapshot_id.clone(),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(
        read_file(&restore_file).await,
        c2,
        "restored volume must survive snapshot deletion"
    );
    assert_eq!(
        c.create_volume(create(
            name("cs-restore-2"),
            Some(VolumeContentSource {
                r#type: Some(volume_content_source::Type::Snapshot(
                    volume_content_source::SnapshotSource {
                        snapshot_id: snap.snapshot_id.clone(),
                    },
                )),
            }),
        ))
        .await
        .unwrap_err()
        .code(),
        tonic::Code::NotFound
    );

    // The `.csidata` layout only clones through snap-from (next batch):
    // an arbitrary volume/snapshot content source must be refused before any
    // /.csidata directory is allocated, so a legacy 0755 source can never
    // leak its mode/ownership into the 0700 reserved root.
    for content_source in [
        VolumeContentSource {
            r#type: Some(volume_content_source::Type::Volume(
                volume_content_source::VolumeSource {
                    volume_id: source.volume_id.clone(),
                },
            )),
        },
        VolumeContentSource {
            r#type: Some(volume_content_source::Type::Snapshot(
                volume_content_source::SnapshotSource {
                    snapshot_id: format!("snap-{}", "0".repeat(64)),
                },
            )),
        },
    ] {
        assert_eq!(
            c.create_volume(CreateVolumeRequest {
                name: name("csidata-clone"),
                capacity_range: Some(CapacityRange {
                    required_bytes: 1 << 20,
                    limit_bytes: 0,
                }),
                volume_capabilities: vec![mount_capability()],
                parameters: [("csidata", "true"), ("driver", "kernel")]
                    .into_iter()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect(),
                volume_content_source: Some(content_source),
                ..Default::default()
            })
            .await
            .unwrap_err()
            .code(),
            tonic::Code::FailedPrecondition
        );
    }

    for v in [&source.volume_id, &clone.volume_id, &restore.volume_id] {
        c.delete_volume(DeleteVolumeRequest {
            volume_id: v.clone(),
            ..Default::default()
        })
        .await
        .unwrap();
    }
}

// ---- frozen test: dtfs_csi__params (UC-020 A4, control-plane part) ----

#[tokio::test]
async fn dtfs_csi__params() {
    let mut c = controller_client::ControllerClient::new(channel().await);

    // Valid StorageClass parameters propagate into the volume context, the
    // quota lands on the volume directory, and the list limit takes effect.
    let vid_name = name("params");
    let req = CreateVolumeRequest {
        name: vid_name.clone(),
        capacity_range: Some(CapacityRange {
            required_bytes: 65536,
            limit_bytes: 0
        }),
        volume_capabilities: vec![mount_capability()],
        parameters: [
            ("cache_bytes", "67108864"),
            ("read_bps", "1000"),
            ("write_bps", "2000"),
            ("link_capacity_bps", "1000000"),
            ("read_percent", "50"),
            ("list_entries", "2"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect(),
        ..Default::default()
    };
    let volume = c
        .create_volume(req.clone())
        .await
        .unwrap()
        .into_inner()
        .volume
        .unwrap();
    let vid = volume.volume_id.clone();
    let volume_dir = format!("/volumes/{vid}");
    assert_eq!(
        volume.volume_context.get("subdir").map(String::as_str),
        Some(volume_dir.as_str()),
        "volume context must carry the backend subdir"
    );
    for (key, value) in &req.parameters {
        assert_eq!(
            volume.volume_context.get(key).map(String::as_str),
            Some(value.as_str()),
            "parameter {key} must be passed through the volume context"
        );
    }
    let quota = backend_ok("quota_get", json!({"path": volume_dir})).await;
    assert_eq!(
        quota["bytes"].as_i64(),
        Some(65536),
        "quota must equal the requested capacity"
    );
    assert_eq!(quota["used"].as_i64(), Some(0));

    // list_entries=2: two children list fine, the third disables the listing.
    for f in ["a.txt", "b.txt"] {
        create_file(&format!("{volume_dir}/{f}")).await;
    }
    let entries = backend_ok("list", json!({"path": volume_dir})).await;
    assert_eq!(entries.as_array().map(Vec::len), Some(2));
    create_file(&format!("{volume_dir}/c.txt")).await;
    assert_eq!(
        backend_err_code("list", json!({"path": volume_dir})).await,
        EOVERFLOW,
        "listing past the configured list limit must fail with EOVERFLOW"
    );

    // Quota enforcement: writes inside the quota pass, growth past it fails EDQUOT.
    write_file(&format!("{volume_dir}/a.txt"), &payload(0x11, 16384)).await;
    let quota = backend_ok("quota_get", json!({"path": volume_dir})).await;
    assert_eq!(
        quota["used"].as_i64(),
        Some(16384),
        "quota usage must reflect the written bytes"
    );
    assert_eq!(
        backend_err_code(
            "write",
            json!({"path": format!("{volume_dir}/a.txt"), "offset": 0, "data": b64_encode(&payload(0x22, 131072))})
        )
        .await,
        EDQUOT,
        "growth past the volume quota must fail with EDQUOT"
    );
    c.delete_volume(DeleteVolumeRequest {
        volume_id: vid,
        ..Default::default()
    })
    .await
        .unwrap();

    // Native (kernel driver) parameter split is accepted at provision time.
    let native = c
        .create_volume(CreateVolumeRequest {
            name: name("params-native"),
            capacity_range: Some(CapacityRange {
                required_bytes: 1 << 20,
                limit_bytes: 0
            }),
            volume_capabilities: vec![mount_capability()],
            parameters: [
                ("driver", "kernel"),
                ("rpc_slots", "8"),
                ("cache_bytes", "67108864"),
            ]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner()
        .volume
        .unwrap();
    assert_eq!(native.volume_context.get("driver").map(String::as_str), Some("kernel"));
    c.delete_volume(DeleteVolumeRequest {
        volume_id: native.volume_id,
        ..Default::default()
    })
    .await
        .unwrap();

    // Bind driver parameters (kernel stack) are accepted on the control
    // plane; the actual bind decision is covered by NodeStage unit tests and
    // intentionally never mounts anything in this contract suite.
    let bind = c
        .create_volume(CreateVolumeRequest {
            name: name("params-bind"),
            capacity_range: Some(CapacityRange {
                required_bytes: 1 << 20,
                limit_bytes: 0,
            }),
            volume_capabilities: vec![mount_capability()],
            parameters: [
                ("csidata", "true"),
                ("driver", "bind"),
                ("bind_base", "/srv/dtfs/.csidata"),
            ]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner()
        .volume
        .unwrap();
    assert_eq!(
        bind.volume_context.get("driver").map(String::as_str),
        Some("bind")
    );
    assert_eq!(
        bind.volume_context.get("bind_base").map(String::as_str),
        Some("/srv/dtfs/.csidata")
    );
    c.delete_volume(DeleteVolumeRequest {
        volume_id: bind.volume_id,
        ..Default::default()
    })
    .await
    .unwrap();

    // B3 rollback: the server clone succeeds first, then quota_set fails
    // because the requested capacity is below the source usage. The failed
    // provisioning must remove the cloned tree and the registry record so the
    // same volume name can be retried.
    let rb_source = c
        .create_volume(CreateVolumeRequest {
            name: name("params-rollback-src"),
            capacity_range: Some(CapacityRange {
                required_bytes: 1 << 20,
                limit_bytes: 0,
            }),
            volume_capabilities: vec![mount_capability()],
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner()
        .volume
        .unwrap();
    let rb_src_dir = format!("/volumes/{}", rb_source.volume_id);
    create_file(&format!("{rb_src_dir}/payload.bin")).await;
    write_file(&format!("{rb_src_dir}/payload.bin"), &payload(0x33, 16384)).await;
    let rb_name = name("params-rollback");
    let rb_clone = |required: i64| CreateVolumeRequest {
        name: rb_name.clone(),
        capacity_range: Some(CapacityRange {
            required_bytes: required,
            limit_bytes: 0,
        }),
        volume_capabilities: vec![mount_capability()],
        volume_content_source: Some(VolumeContentSource {
            r#type: Some(volume_content_source::Type::Volume(
                volume_content_source::VolumeSource {
                    volume_id: rb_source.volume_id.clone(),
                },
            )),
        }),
        ..Default::default()
    };
    assert_eq!(
        c.create_volume(rb_clone(4096)).await.unwrap_err().code(),
        tonic::Code::ResourceExhausted,
        "a capacity below the source usage must fail quota_set"
    );
    let rb_vid = volume_id_of(&rb_name);
    let listed = c
        .list_volumes(ListVolumesRequest {
            max_entries: 1000,
            starting_token: String::new(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert!(
        listed
            .entries
            .iter()
            .all(|e| e.volume.as_ref().map(|v| v.volume_id.as_str()) != Some(rb_vid.as_str())),
        "the rolled-back attempt must leave no visible volume"
    );
    assert_eq!(
        backend_err_code("stat", json!({"path": format!("/volumes/{rb_vid}")})).await,
        ENOENT,
        "the rolled-back clone tree must be removed"
    );
    let rb_retry = c
        .create_volume(rb_clone(1 << 20))
        .await
        .unwrap()
        .into_inner()
        .volume
        .unwrap();
    assert_eq!(
        read_file(&format!("/volumes/{}/payload.bin", rb_retry.volume_id)).await,
        payload(0x33, 16384),
        "the same-name retry must clone the source content"
    );
    for vid in [&rb_retry.volume_id, &rb_source.volume_id] {
        c.delete_volume(DeleteVolumeRequest {
            volume_id: vid.clone(),
            ..Default::default()
        })
        .await
        .unwrap();
    }

    // `.csidata` layout: csidata=true allocates a random csidata:<id8>
    // handle, creates /.csidata/<id8> as a root-owned 0700 directory, replays
    // idempotently by name, records snap-from without consuming it, and
    // DeleteVolume removes only its own child directory.
    let cs_name = name("params-csidata");
    let cs_req = CreateVolumeRequest {
        name: cs_name.clone(),
        capacity_range: Some(CapacityRange {
            required_bytes: 1 << 20,
            limit_bytes: 0,
        }),
        volume_capabilities: vec![mount_capability()],
        parameters: [
            ("csidata", "true"),
            ("driver", "kernel"),
            ("snap-from", "snap-not-consumed"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect(),
        ..Default::default()
    };
    let cs = c
        .create_volume(cs_req.clone())
        .await
        .unwrap()
        .into_inner()
        .volume
        .unwrap();
    let id8 = cs
        .volume_id
        .strip_prefix("csidata:")
        .expect("csidata handle")
        .to_owned();
    assert_eq!(id8.len(), 8, "id8 must be eight characters");
    assert!(
        id8.bytes().all(|b| b.is_ascii_alphanumeric()),
        "id8 alphabet: {id8}"
    );
    let cs_dir = format!("/.csidata/{id8}");
    assert_eq!(
        cs.volume_context.get("subdir").map(String::as_str),
        Some(cs_dir.as_str()),
        "csidata volume context must carry the reserved-root subdir"
    );
    for key in ["csidata", "driver", "snap-from"] {
        assert!(
            cs.volume_context.contains_key(key),
            "csidata volume context must carry {key}"
        );
    }
    let replay = c
        .create_volume(cs_req)
        .await
        .unwrap()
        .into_inner()
        .volume
        .unwrap();
    assert_eq!(
        replay.volume_id, cs.volume_id,
        "a csidata replay must return the same handle"
    );
    for path in ["/.csidata".to_string(), cs_dir.clone()] {
        let stat = backend_ok("stat", json!({"path": path})).await;
        assert_eq!(
            stat["kind"].as_str(),
            Some("dir"),
            "{path} must be a directory"
        );
        assert_eq!(
            stat["mode"].as_u64().unwrap() & 0o777,
            0o700,
            "{path} must be 0700"
        );
        assert_eq!(stat["uid"].as_u64(), Some(0), "{path} must be root-owned");
        assert_eq!(stat["gid"].as_u64(), Some(0), "{path} must be root-grouped");
    }
    c.delete_volume(DeleteVolumeRequest {
        volume_id: cs.volume_id,
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(
        backend_err_code("stat", json!({"path": cs_dir})).await,
        ENOENT,
        "DeleteVolume must remove the per-PV csidata directory"
    );
    assert_eq!(
        backend_ok("stat", json!({"path": "/.csidata"})).await["kind"].as_str(),
        Some("dir"),
        "the reserved root must survive DeleteVolume"
    );

    // Illegal parameter values are rejected up front.
    let bad: &[(&str, &str)] = &[
        ("foo", "1"),             // unknown parameter
        ("cache_bytes", "abc"),   // non-numeric
        ("cache_bytes", "-1"),    // non-numeric for u64
        ("read_bps", "-1"),       // non-numeric for u64
        ("max_inflight", "0"),    // out of range
        ("max_inflight", "65"),   // out of range
        ("rpc_slots", "8"),       // native parameter on the default FUSE driver
        ("read_percent", "101"),  // percentage above 100
        ("read_percent", "50"),   // percentage without measured link capacity
        ("write_percent", "50"),  // percentage without measured link capacity
        ("driver", "virtio"),     // unsupported driver value
        ("csidata", "yes"),       // csidata must be "true"/"false"
        ("csidata", "TRUE"),      // case-sensitive
    ];
    for (key, value) in bad {
        assert_eq!(
            c.create_volume(CreateVolumeRequest {
                name: name("params-bad"),
                capacity_range: Some(CapacityRange {
                    required_bytes: 1 << 20,
                    limit_bytes: 2 << 20
                }),
                volume_capabilities: vec![mount_capability()],
                parameters: [(key.to_string(), value.to_string())].into_iter().collect(),
                ..Default::default()
            })
            .await
            .unwrap_err()
            .code(),
            tonic::Code::InvalidArgument,
            "{key}={value} must be rejected"
        );
    }
    // csidata requires the kernel data plane; the FUSE default is refused.
    for driver in [None, Some("fuse")] {
        let mut parameters: std::collections::HashMap<String, String> =
            [("csidata".to_string(), "true".to_string())]
                .into_iter()
                .collect();
        if let Some(driver) = driver {
            parameters.insert("driver".into(), driver.into());
        }
        assert_eq!(
            c.create_volume(CreateVolumeRequest {
                name: name("params-bad-csidata"),
                capacity_range: Some(CapacityRange {
                    required_bytes: 1 << 20,
                    limit_bytes: 2 << 20,
                }),
                volume_capabilities: vec![mount_capability()],
                parameters,
                ..Default::default()
            })
            .await
            .unwrap_err()
            .code(),
            tonic::Code::InvalidArgument,
            "csidata with driver={driver:?} must be rejected"
        );
    }

    // Native driver rejects FUSE parameters and out-of-range native cache.
    for (key, value) in [
        ("data_transport", "raw-http"),
        ("max_inflight", "8"),
        ("cache_bytes", "1"),
    ] {
        assert_eq!(
            c.create_volume(CreateVolumeRequest {
                name: name("params-bad-native"),
                capacity_range: Some(CapacityRange {
                    required_bytes: 1 << 20,
                    limit_bytes: 2 << 20
                }),
                volume_capabilities: vec![mount_capability()],
                parameters: [
                    ("driver".to_string(), "kernel".to_string()),
                    (key.to_string(), value.to_string())
                ]
                .into_iter()
                .collect(),
                ..Default::default()
            })
            .await
            .unwrap_err()
            .code(),
            tonic::Code::InvalidArgument,
            "driver=kernel with {key}={value} must be rejected"
        );
    }

    // Illegal shapes outside the parameter map.
    let shape = |name: String,
                 capacity: Option<CapacityRange>,
                 mutable_params: bool| CreateVolumeRequest {
        name,
        capacity_range: capacity,
        volume_capabilities: vec![mount_capability()],
        mutable_parameters: if mutable_params {
            [("a".to_string(), "b".to_string())].into_iter().collect()
        } else {
            Default::default()
        },
        ..Default::default()
    };
    assert_eq!(
        c.create_volume(shape(String::new(), None, false))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::InvalidArgument
    );
    assert_eq!(
        c.create_volume(shape("x".repeat(256), None, false))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::InvalidArgument
    );
    assert_eq!(
        c.create_volume(shape(name("params-mutable"), None, true))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::InvalidArgument
    );
    assert_eq!(
        c.create_volume(shape(
            name("params-capacity"),
            Some(CapacityRange {
                required_bytes: -1,
                limit_bytes: 0
            }),
            false
        ))
        .await
        .unwrap_err()
        .code(),
        tonic::Code::InvalidArgument
    );
    assert_eq!(
        c.create_volume(shape(
            name("params-capacity"),
            Some(CapacityRange {
                required_bytes: 2 << 20,
                limit_bytes: 1 << 20
            }),
            false
        ))
        .await
        .unwrap_err()
        .code(),
        tonic::Code::InvalidArgument
    );

    // list_entries outside the server envelope fails the create as well.
    let envelope_name = name("params-list-envelope");
    let envelope_vid = volume_id_of(&envelope_name);
    assert_eq!(
        c.create_volume(CreateVolumeRequest {
            name: envelope_name,
            capacity_range: Some(CapacityRange {
                required_bytes: 1 << 20,
                limit_bytes: 2 << 20
            }),
            volume_capabilities: vec![mount_capability()],
            parameters: [("list_entries".to_string(), "0".to_string())].into_iter().collect(),
            ..Default::default()
        })
        .await
        .unwrap_err()
        .code(),
        tonic::Code::InvalidArgument
    );
    // The aborted create leaves no visible volume; its record is removable.
    c.delete_volume(DeleteVolumeRequest {
        volume_id: envelope_vid,
        ..Default::default()
    })
    .await
    .unwrap();
}

// ---- frozen test: dtfs_csi__expand_reclaim (UC-020 A5, control-plane part) ----

#[tokio::test]
async fn dtfs_csi__expand_reclaim() {
    let mut c = controller_client::ControllerClient::new(channel().await);
    let create = |name: String| CreateVolumeRequest {
        name,
        capacity_range: Some(CapacityRange {
            required_bytes: 1 << 20,
            limit_bytes: 2 << 20,
        }),
        volume_capabilities: vec![mount_capability()],
        ..Default::default()
    };
    let expand = |volume_id: String, required: i64, limit: i64| ControllerExpandVolumeRequest {
        volume_id,
        capacity_range: Some(CapacityRange {
            required_bytes: required,
            limit_bytes: limit,
        }),
        ..Default::default()
    };

    let growing = c
        .create_volume(create(name("er-grow")))
        .await
        .unwrap()
        .into_inner()
        .volume
        .unwrap();
    let neighbour = c
        .create_volume(create(name("er-neighbour")))
        .await
        .unwrap()
        .into_inner()
        .volume
        .unwrap();
    // Shared-chunk scenario: identical content written into both volumes
    // dedups onto shared chunks; each volume also carries its own distinct
    // content. The deleted volume then diverges its copy, leaving the
    // neighbour as the last reference to the shared chunks at delete time.
    let shared = payload(0x5A, 8192);
    let grow_dir = format!("/volumes/{}", growing.volume_id);
    let neighbour_dir = format!("/volumes/{}", neighbour.volume_id);
    let grow_shared = format!("{grow_dir}/shared.bin");
    let grow_own = format!("{grow_dir}/own.bin");
    let neighbour_shared = format!("{neighbour_dir}/shared.bin");
    let neighbour_own = format!("{neighbour_dir}/own.bin");
    let grow_private = payload(0x31, 4096);
    let neighbour_private = payload(0x42, 4096);
    for f in [&grow_shared, &grow_own, &neighbour_shared, &neighbour_own] {
        create_file(f).await;
    }
    write_file(&grow_shared, &shared).await;
    write_file(&neighbour_shared, &shared).await;
    write_file(&grow_own, &grow_private).await;
    write_file(&neighbour_own, &neighbour_private).await;
    write_file(&grow_shared, &payload(0x77, 8192)).await;

    // Online expansion raises the returned capacity and the backend quota.
    let expanded = c
        .controller_expand_volume(expand(growing.volume_id.clone(), 2 << 20, 4 << 20))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(expanded.capacity_bytes, 2 << 20);
    assert!(!expanded.node_expansion_required);
    let quota = backend_ok("quota_get", json!({"path": format!("/volumes/{}", growing.volume_id)}))
        .await;
    assert_eq!(
        quota["bytes"].as_i64(),
        Some(2 << 20),
        "expansion must raise the volume quota"
    );
    // Repeating the same expansion is idempotent.
    let again = c
        .controller_expand_volume(expand(growing.volume_id.clone(), 2 << 20, 4 << 20))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(again.capacity_bytes, 2 << 20);

    // Shrinking and malformed ranges are refused.
    assert_eq!(
        c.controller_expand_volume(expand(growing.volume_id.clone(), 1 << 20, 2 << 20))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::InvalidArgument
    );
    assert_eq!(
        c.controller_expand_volume(expand(growing.volume_id.clone(), 0, 2 << 20))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::InvalidArgument
    );
    assert_eq!(
        c.controller_expand_volume(expand(growing.volume_id.clone(), 3 << 20, 2 << 20))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::InvalidArgument
    );
    assert_eq!(
        c.controller_expand_volume(expand(format!("vol-{}", "0".repeat(64)), 2 << 20, 4 << 20))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::NotFound
    );

    // Reclaim: deleting one volume removes exactly its own tree, while the
    // neighbour's complete content — the dedup-shared chunks it is now the
    // last reference to, and its private chunks — must read back intact.
    c.delete_volume(DeleteVolumeRequest {
        volume_id: growing.volume_id.clone(),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(
        backend_err_code("stat", json!({"path": format!("/volumes/{}", growing.volume_id)})).await,
        ENOENT,
        "deleted volume directory must be gone"
    );
    assert_eq!(
        read_file(&neighbour_shared).await,
        shared,
        "shared-chunk content must survive the other volume's deletion"
    );
    assert_eq!(
        read_file(&neighbour_own).await,
        neighbour_private,
        "private content must survive the other volume's deletion"
    );

    c.delete_volume(DeleteVolumeRequest {
        volume_id: neighbour.volume_id,
        ..Default::default()
    })
    .await
    .unwrap();
}
