//! Real native-node acceptance asset. Execute only in the independently guarded
//! Spot lane; absent configuration is a setup failure, not a skipped test.
use dtfs_csi::csi::*;
use std::{
    collections::HashMap,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};
use tonic::transport::{Channel, Endpoint};
use tower::service_fn;

async fn channel() -> Channel {
    let socket = PathBuf::from(
        std::env::var("DTFS_CSI_KERNEL_TEST_SOCKET")
            .expect("dedicated Spot CSI socket is required"),
    );
    assert!(socket.is_absolute());
    Endpoint::try_from("http://localhost")
        .unwrap()
        .connect_with_connector(service_fn(move |_| {
            tokio::net::UnixStream::connect(socket.clone())
        }))
        .await
        .expect("dedicated native CSI endpoint unavailable")
}
fn capability() -> VolumeCapability {
    VolumeCapability {
        access_type: Some(volume_capability::AccessType::Mount(Default::default())),
        access_mode: Some(volume_capability::AccessMode { mode: 5 }),
    }
}
#[tokio::test]
async fn native_stage_replay_readonly_bind_unstage_on_live_spot() {
    let root = PathBuf::from(
        std::env::var("DTFS_CSI_KERNEL_TEST_ROOT")
            .expect("exclusive native test mount root is required"),
    );
    assert!(
        root.is_absolute()
            && root != std::path::Path::new("/")
            && !root.to_string_lossy().contains(char::is_whitespace)
    );
    let run = format!(
        "native-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let stage = root.join(&run).join("stage");
    let target = root.join(&run).join("publish");
    let mut controller = controller_client::ControllerClient::new(channel().await);
    let mut node = node_client::NodeClient::new(channel().await);
    let volume = controller
        .create_volume(CreateVolumeRequest {
            name: run.clone(),
            capacity_range: Some(CapacityRange {
                required_bytes: 16 << 20,
                limit_bytes: 32 << 20,
            }),
            volume_capabilities: vec![capability()],
            parameters: HashMap::from([
                ("driver".into(), "kernel".into()),
                ("cache_bytes".into(), "67108864".into()),
                ("rpc_slots".into(), "8".into()),
            ]),
            ..Default::default()
        })
        .await
        .expect("native volume provisioning failed")
        .into_inner()
        .volume
        .unwrap();
    let request = NodeStageVolumeRequest {
        volume_id: volume.volume_id.clone(),
        staging_target_path: stage.to_string_lossy().into_owned(),
        volume_context: volume.volume_context.clone(),
        volume_capability: Some(capability()),
        ..Default::default()
    };
    node.node_stage_volume(request.clone())
        .await
        .expect("live Spot guard and real kernel mount must succeed");
    node.node_stage_volume(request)
        .await
        .expect("same native stage must be idempotent");
    let mounts = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
    let entry = mounts
        .lines()
        .find(|line| line.split_whitespace().nth(4) == stage.to_str())
        .expect("native stage absent from local mount namespace");
    assert_eq!(
        entry
            .split(" - ")
            .nth(1)
            .and_then(|part| part.split_whitespace().next()),
        Some("dtfs")
    );
    let file = stage.join("roundtrip.bin");
    let data: Vec<u8> = (0..65537).map(|n| (n % 251) as u8).collect();
    std::fs::write(&file, &data).unwrap();
    std::fs::File::open(&file).unwrap().sync_all().unwrap();
    assert_eq!(std::fs::read(&file).unwrap(), data);
    node.node_publish_volume(NodePublishVolumeRequest {
        volume_id: volume.volume_id.clone(),
        staging_target_path: stage.to_string_lossy().into_owned(),
        target_path: target.to_string_lossy().into_owned(),
        volume_context: volume.volume_context.clone(),
        volume_capability: Some(capability()),
        readonly: true,
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(std::fs::read(target.join("roundtrip.bin")).unwrap(), data);
    assert_eq!(
        std::fs::write(target.join("forbidden.bin"), b"no")
            .unwrap_err()
            .raw_os_error(),
        Some(libc::EROFS)
    );
    assert_eq!(
        node.node_unstage_volume(NodeUnstageVolumeRequest {
            volume_id: volume.volume_id.clone(),
            staging_target_path: stage.to_string_lossy().into_owned()
        })
        .await
        .unwrap_err()
        .code(),
        tonic::Code::FailedPrecondition
    );
    node.node_unpublish_volume(NodeUnpublishVolumeRequest {
        volume_id: volume.volume_id.clone(),
        target_path: target.to_string_lossy().into_owned(),
    })
    .await
    .unwrap();
    std::fs::remove_file(file).unwrap();
    node.node_unstage_volume(NodeUnstageVolumeRequest {
        volume_id: volume.volume_id.clone(),
        staging_target_path: stage.to_string_lossy().into_owned(),
    })
    .await
    .unwrap();
    controller
        .delete_volume(DeleteVolumeRequest {
            volume_id: volume.volume_id,
            ..Default::default()
        })
        .await
        .unwrap();
    std::fs::remove_dir(&target).unwrap();
    std::fs::remove_dir(&stage).unwrap();
    std::fs::remove_dir(root.join(run)).unwrap();
}
