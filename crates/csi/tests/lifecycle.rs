//! Dedicated-node integration suite; requires a real running CSI UDS endpoint.
//! No skip fallback: absent environment is a setup failure, never a green test.
use dtfs_csi::csi::*;
use std::{
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};
use tonic::transport::{Channel, Endpoint};
use tower::service_fn;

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
fn mount_capability() -> VolumeCapability {
    VolumeCapability {
        access_type: Some(volume_capability::AccessType::Mount(Default::default())),
        access_mode: Some(volume_capability::AccessMode { mode: 5 }),
    }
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
#[tokio::test]
async fn real_identity_and_health() {
    let mut c = identity_client::IdentityClient::new(channel().await);
    let info = c
        .get_plugin_info(GetPluginInfoRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(info.name, "csi.dtfs.io");
    assert!(!info.vendor_version.is_empty());
    assert_eq!(
        c.probe(ProbeRequest {}).await.unwrap().into_inner().ready,
        Some(true)
    );
}
#[tokio::test]
async fn real_create_replay_clone_snapshot_expand_delete() {
    let mut c = controller_client::ControllerClient::new(channel().await);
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
    let second = c
        .create_volume(create.clone())
        .await
        .unwrap()
        .into_inner()
        .volume
        .unwrap();
    assert_eq!(first.volume_id, second.volume_id);
    assert_eq!(first.capacity_bytes, 1 << 20);
    let mut different = create;
    different
        .parameters
        .insert("cache_bytes".into(), "10000".into());
    assert_eq!(
        c.create_volume(different).await.unwrap_err().code(),
        tonic::Code::AlreadyExists
    );
    let snap = c
        .create_snapshot(CreateSnapshotRequest {
            source_volume_id: first.volume_id.clone(),
            name: name("snapshot"),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner()
        .snapshot
        .unwrap();
    assert!(snap.ready_to_use);
    assert_eq!(snap.source_volume_id, first.volume_id);
    let clone = c
        .create_volume(CreateVolumeRequest {
            name: name("clone"),
            capacity_range: Some(CapacityRange {
                required_bytes: 1 << 20,
                limit_bytes: 0,
            }),
            volume_capabilities: vec![mount_capability()],
            volume_content_source: Some(VolumeContentSource {
                r#type: Some(volume_content_source::Type::Snapshot(
                    volume_content_source::SnapshotSource {
                        snapshot_id: snap.snapshot_id.clone(),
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
            volume_id: clone.volume_id.clone(),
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
    c.delete_snapshot(DeleteSnapshotRequest {
        snapshot_id: snap.snapshot_id,
        ..Default::default()
    })
    .await
    .unwrap();
    for v in [first.volume_id, clone.volume_id] {
        let delete = DeleteVolumeRequest {
            volume_id: v,
            ..Default::default()
        };
        c.delete_volume(delete.clone()).await.unwrap();
        c.delete_volume(delete).await.unwrap();
    }
}
#[tokio::test]
async fn real_invalid_capabilities_and_percent_rejected() {
    let mut c = controller_client::ControllerClient::new(channel().await);
    let blocked = CreateVolumeRequest {
        name: name("invalid"),
        volume_capabilities: vec![VolumeCapability {
            access_type: Some(volume_capability::AccessType::Block(Default::default())),
            access_mode: Some(volume_capability::AccessMode { mode: 1 }),
        }],
        ..Default::default()
    };
    assert_eq!(
        c.create_volume(blocked).await.unwrap_err().code(),
        tonic::Code::InvalidArgument
    );
    let bad_percent = CreateVolumeRequest {
        name: name("percent"),
        volume_capabilities: vec![mount_capability()],
        parameters: std::collections::HashMap::from([("read_percent".into(), "50".into())]),
        ..Default::default()
    };
    assert_eq!(
        c.create_volume(bad_percent).await.unwrap_err().code(),
        tonic::Code::InvalidArgument
    );
}
