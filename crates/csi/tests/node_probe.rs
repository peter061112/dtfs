//! Acceptance-lane CSI node probe (diagnostics, not a frozen contract test).
//!
//! Connects to a live dtfs-csi node plugin UDS exactly like kubelet's
//! grpc-go would (plain and percent-encoded-authority variants), then calls
//! NodeGetInfo and NodeStageVolume to surface the precise failure stage.
//!
//! Env:
//!   DTFS_CSI_TEST_SOCKET  absolute UDS path of the node plugin
//!   DTFS_PROBE_MODE       plain | authority   (default: both, sequentially)
#![allow(non_snake_case)]
use dtfs_csi::csi::*;
use std::path::PathBuf;
use tonic::transport::{Channel, Endpoint};
use tower::service_fn;

fn sock() -> PathBuf {
    PathBuf::from(std::env::var("DTFS_CSI_TEST_SOCKET").expect("socket env"))
}

async fn channel_with_authority(authority: String) -> Channel {
    let path = sock();
    Endpoint::try_from(authority)
        .unwrap()
        .connect_with_connector(service_fn(move |_| {
            tokio::net::UnixStream::connect(path.clone())
        }))
        .await
        .expect("csi socket unavailable")
}

fn pct(path: &str) -> String {
    let mut out = String::new();
    for b in path.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

async fn probe(label: &str, authority: String) {
    println!("== {label}: authority={authority}");
    let channel = channel_with_authority(authority).await;
    let mut n = node_client::NodeClient::new(channel);
    match n.node_get_info(NodeGetInfoRequest {}).await {
        Ok(info) => println!("  NodeGetInfo OK node_id={}", info.into_inner().node_id),
        Err(e) => {
            println!("  NodeGetInfo ERR code={:?} msg={}", e.code(), e.message());
            return;
        }
    }
    let req = NodeStageVolumeRequest {
        volume_id: "vol-0000000000000000000000000000000000000000000000000000000000000000".into(),
        publish_context: Default::default(),
        staging_target_path: "/data/kubelet/plugins/kubernetes.io/csi/volumeDevices/probe-stage".into(),
        volume_capability: Some(VolumeCapability {
            access_type: Some(volume_capability::AccessType::Mount(Default::default())),
            access_mode: Some(volume_capability::AccessMode { mode: 5 }),
        }),
        secrets: Default::default(),
        volume_context: std::collections::HashMap::from([
            ("subdir".to_string(), "/volumes/vol-0000".to_string()),
            ("driver".to_string(), "kernel".to_string()),
        ]),
    };
    match n.node_stage_volume(req).await {
        Ok(_) => println!("  NodeStageVolume OK"),
        Err(e) => println!("  NodeStageVolume ERR code={:?} msg={}", e.code(), e.message()),
    }
}

async fn raw_authority_probe(label: &str, authority: String) {
    println!("== raw-h2 {label}: authority={authority}");
    let stream = match tokio::net::UnixStream::connect(sock()).await {
        Ok(s) => s,
        Err(e) => {
            println!("  connect ERR {e}");
            return;
        }
    };
    let (mut send, connection) = match h2::client::handshake(stream).await {
        Ok(v) => v,
        Err(e) => {
            println!("  h2 handshake ERR {e}");
            return;
        }
    };
    tokio::spawn(async move {
        let _ = connection.await;
    });
    // Empty NodeGetInfoRequest: 5-byte gRPC frame (no compression, len 0).
    let uri = format!("http://{authority}/csi.v1.Node/NodeGetInfo");
    let uri = match http::Uri::try_from(uri.clone()) {
        Ok(u) => u,
        Err(e) => {
            println!("  build uri ERR {e} for {uri}");
            return;
        }
    };
    let req = http::Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .header("grpc-accept-encoding", "identity")
        .version(http::Version::HTTP_2)
        .body(())
        .unwrap();
    println!("  request authority sent: {:?}", req.uri().authority());
    let (resp, mut body) = send.send_request(req, false).unwrap();
    body.send_data(bytes::Bytes::from_static(&[0, 0, 0, 0, 0]), true)
        .unwrap();
    match resp.await {
        Ok(resp) => {
            let status = resp.status();
            let mut b = resp.into_body();
            while let Some(_chunk) = b.data().await {}
            let trailers = b.trailers().await;
            println!("  response status={status} trailers={:?}", trailers.map(|t| format!("{t:?}")));
        }
        Err(e) => println!("  response ERR {e}"),
    }
}

#[tokio::test]
async fn snapacc_csi_node_probe() {
    let mode = std::env::var("DTFS_PROBE_MODE").unwrap_or_default();
    let plain = "http://localhost".to_string();
    let enc = format!("http://{}", pct(&sock().to_string_lossy()));
    if mode != "authority" {
        probe("plain", plain).await;
    }
    if mode != "plain" {
        raw_authority_probe("kubelet-style", enc).await;
    }
}
