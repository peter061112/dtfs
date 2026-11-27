//! FUSE mount preconditions for the exclusive claim (`mount --exclusive`).
//!
//! These validations happen before any connection or mount syscall. The claim
//! wire itself (EBUSY denial, epoch fencing, release) is covered against a
//! real tonic mock in `dtfs-client`'s `proto` tests; the daemon only threads
//! the mount identity through.
use dtfs_client::{Client, Config, FuseClient};
use dtfs_fuse::{
    mount_with_profile_background_and_claim, CacheProfile, MountPrefetchOptions,
};
use std::{path::Path, sync::Arc, time::Duration};

fn meta() -> Arc<FuseClient> {
    Arc::new(
        FuseClient::connect("127.0.0.1:1", String::new(), 2, 4, Duration::from_secs(1)).unwrap(),
    )
}

fn data() -> Client {
    Client::new(Config {
        raw_http_io: true,
        ..Config::default()
    })
    .unwrap()
}

#[test]
fn exclusive_claim_requires_the_writeback_profile() {
    let error = mount_with_profile_background_and_claim(
        meta(),
        data(),
        "/work",
        Path::new("/tmp/dtfs-claim-test-mountpoint"),
        64,
        false,
        CacheProfile::Compat,
        None,
        None,
        Some(7),
        MountPrefetchOptions::default(),
    )
    .unwrap_err();
    assert_eq!(error.code, libc::EINVAL);
}

#[test]
fn exclusive_claim_rejects_a_zero_mount_identity() {
    let error = mount_with_profile_background_and_claim(
        meta(),
        data(),
        "/work",
        Path::new("/tmp/dtfs-claim-test-mountpoint"),
        64,
        false,
        CacheProfile::IsolatedWriteback {
            metadata_ttl: Duration::from_millis(100),
        },
        None,
        None,
        Some(0),
        MountPrefetchOptions::default(),
    )
    .unwrap_err();
    assert_eq!(error.code, libc::EINVAL);
}

#[test]
fn the_daemon_rejects_the_json_data_transport() {
    // File data must stay on the raw binary transport; the JSON data path is
    // forbidden for FUSE. The constructor enforces it even if a caller
    // bypasses the CLI validation.
    let error = dtfs_fuse::Dtfs::new(meta(), Client::new(Config::default()).unwrap(), "/work", 64)
        .unwrap_err();
    assert_eq!(error.code, libc::EINVAL);
    assert!(
        error.message.contains("raw binary transport"),
        "{}",
        error.message
    );
}
