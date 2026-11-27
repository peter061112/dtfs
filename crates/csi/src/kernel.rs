//! Node-administrator-owned native mount configuration and live Spot attestation.
//! No volume parameter can replace the guard binary or redirect the service token.
use serde::Deserialize;
use std::{
    net::SocketAddrV4,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{atomic::AtomicBool, Arc},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{io::AsyncReadExt, process::Command};
use tonic::Status;

#[derive(Clone)]
pub struct KernelMount {
    pub(crate) server: SocketAddrV4,
    guard_binary: PathBuf,
}
#[derive(Deserialize)]
struct Evidence {
    node_id: String,
    provider_id: String,
    spot: bool,
    exclusive: bool,
    kernel: String,
    verified_at: u64,
}
impl KernelMount {
    pub fn new(server: &str, guard_binary: PathBuf) -> Result<Self, Status> {
        let server = server.parse::<SocketAddrV4>().map_err(|_| {
            Status::invalid_argument("DTFS_KERNEL_SERVER must be an explicit IPv4:port")
        })?;
        if server.port() == 0
            || server.ip().is_unspecified()
            || server.ip().is_multicast()
            || server.ip().is_broadcast()
        {
            return Err(Status::invalid_argument(
                "kernel server must be unicast with a nonzero port",
            ));
        }
        if !guard_binary.is_absolute()
            || guard_binary
                .components()
                .any(|p| matches!(p, std::path::Component::ParentDir))
        {
            return Err(Status::invalid_argument(
                "kernel guard must be an administrator-configured absolute path",
            ));
        }
        Ok(Self {
            server,
            guard_binary,
        })
    }
    pub(crate) async fn verify(
        &self,
        node_id: &str,
        degraded: Arc<AtomicBool>,
    ) -> Result<(), Status> {
        verify_guard_file(&self.guard_binary)?;
        let mut command = Command::new(&self.guard_binary);
        command
            .args(["--node-name", node_id, "--operation", "mount"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true);
        let mut child = command
            .spawn()
            .map_err(|_| Status::failed_precondition("live Spot guard could not start"))?;
        let reader = child
            .stdout
            .take()
            .ok_or_else(|| Status::internal("guard stdout missing"))?;
        let operation = async {
            let mut output = Vec::with_capacity(16385);
            let mut limited = reader.take(16385);
            limited
                .read_to_end(&mut output)
                .await
                .map_err(|_| Status::failed_precondition("Spot guard output unreadable"))?;
            if output.len() > 16384 {
                return Err(Status::failed_precondition(
                    "Spot guard output exceeds limit",
                ));
            }
            let status = child
                .wait()
                .await
                .map_err(|_| Status::failed_precondition("Spot guard process failed"))?;
            if !status.success() {
                return Err(Status::failed_precondition(
                    "live Spot attestation rejected this node",
                ));
            }
            let local_kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease")
                .map_err(|_| Status::failed_precondition("local kernel identity unavailable"))?;
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| Status::failed_precondition("node clock invalid"))?
                .as_secs();
            verify_evidence(&output, node_id, local_kernel.trim(), now)
        };
        let result = tokio::time::timeout(Duration::from_secs(30), operation).await;
        match result {
            Ok(Ok(())) => Ok(()),
            Ok(Err(error)) => {
                crate::reap_child_bounded(child, degraded, "live Spot guard process".into()).await;
                Err(error)
            }
            Err(_) => {
                crate::reap_child_bounded(child, degraded, "live Spot guard process".into()).await;
                Err(Status::deadline_exceeded("live Spot attestation timed out"))
            }
        }
    }
}
fn verify_guard_file(path: &Path) -> Result<(), Status> {
    // SAFETY: geteuid takes no arguments and has no memory effects.
    let owner = unsafe { libc::geteuid() };
    for component in path.ancestors() {
        let info = std::fs::symlink_metadata(component)
            .map_err(|_| Status::failed_precondition("administrator Spot guard path missing"))?;
        if info.file_type().is_symlink()
            || (info.uid() != 0 && info.uid() != owner)
            || info.permissions().mode() & 0o022 != 0
        {
            return Err(Status::failed_precondition(
                "Spot guard path is not administrator-owned and protected",
            ));
        }
        if component == path && (!info.is_file() || info.permissions().mode() & 0o111 == 0) {
            return Err(Status::failed_precondition(
                "Spot guard is not an executable regular file",
            ));
        }
        if component != path && !info.is_dir() {
            return Err(Status::failed_precondition(
                "Spot guard parent is not a directory",
            ));
        }
    }
    Ok(())
}
fn verify_evidence(bytes: &[u8], node_id: &str, kernel: &str, now: u64) -> Result<(), Status> {
    let evidence: Evidence = serde_json::from_slice(bytes)
        .map_err(|_| Status::failed_precondition("Spot guard returned invalid evidence"))?;
    if evidence.node_id != node_id
        || evidence.provider_id.is_empty()
        || evidence.provider_id.len() > 512
        || !evidence.spot
        || !evidence.exclusive
        || evidence.kernel != kernel
        || !kernel.starts_with("5.15.")
        || evidence.verified_at > now.saturating_add(5)
        || now.saturating_sub(evidence.verified_at) > 30
    {
        return Err(Status::failed_precondition(
            "live Spot identity, isolation, kernel or freshness check failed",
        ));
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> serde_json::Value {
        serde_json::json!({"node_id":"dtfs-spot-0","provider_id":"bcc://test-id","spot":true,"exclusive":true,"kernel":"5.15.0-test","verified_at":1000})
    }
    #[test]
    fn live_evidence_is_bound_to_node_kernel_and_time() {
        assert!(verify_evidence(
            &serde_json::to_vec(&fixture()).unwrap(),
            "dtfs-spot-0",
            "5.15.0-test",
            1005
        )
        .is_ok());
        for (key, value) in [
            ("node_id", serde_json::json!("shared-node")),
            ("provider_id", serde_json::json!("")),
            ("spot", serde_json::json!(false)),
            ("exclusive", serde_json::json!(false)),
            ("kernel", serde_json::json!("6.1.0")),
            ("verified_at", serde_json::json!(900)),
            ("verified_at", serde_json::json!(1020)),
        ] {
            let mut data = fixture();
            data[key] = value;
            assert!(
                verify_evidence(
                    &serde_json::to_vec(&data).unwrap(),
                    "dtfs-spot-0",
                    "5.15.0-test",
                    1005
                )
                .is_err(),
                "accepted invalid {key}"
            );
        }
        assert!(verify_evidence(b"{}", "dtfs-spot-0", "5.15.0-test", 1005).is_err());
    }
    #[test]
    fn native_transport_is_explicit_and_guard_is_not_volume_controlled() {
        assert!(KernelMount::new("192.0.2.10:9841", "/opt/dtfs/kernel/preflight.py".into()).is_ok());
        for addr in [
            "server:9841",
            "http://192.0.2.10:9841",
            "192.0.2.10",
            "0.0.0.0:9841",
            "192.0.2.10:0",
        ] {
            assert!(KernelMount::new(addr, "/opt/dtfs/kernel/preflight.py".into()).is_err());
        }
        assert!(KernelMount::new("192.0.2.10:9841", "./preflight.py".into()).is_err());
    }
}
