//! A conflicting exclusive claim must fail the mount immediately with EBUSY
//! and the authority's non-sensitive message -- never retry or hang.
//!
//! The mock gRPC authority implements only the RPCs the mount path uses before
//! `mount(2)`: WhoAmI, Stat, Lookup and Claim.
use dtfs_client::{pb, Client, Config, FuseClient};
use dtfs_fuse::{
    mount_with_profile_background_and_claim, CacheProfile, MountPrefetchOptions,
};
use std::{
    net::TcpListener,
    path::Path,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    thread,
    time::{Duration, Instant},
};
use tonic::transport::Server;
use tonic::{Request, Response, Status};

#[derive(Default)]
struct State {
    claim_calls: AtomicUsize,
}

#[derive(Clone, Default)]
struct Mock {
    state: Arc<State>,
}

fn dir_stat(ino: u64) -> pb::Stat {
    pb::Stat {
        ino,
        size: 4096,
        mode: 0o755,
        uid: 0,
        gid: 0,
        nlink: 2,
        kind: 2,
        rdev: 0,
        atime_ns: 0,
        mtime_ns: 0,
        ctime_ns: 0,
        generation: 1,
        xattr_hint: 0,
    }
}

fn ok<T>(payload: T) -> Response<T> {
    Response::new(payload)
}

#[tonic::async_trait]
impl pb::fuse_server::Fuse for Mock {

    // Additive v1 2026-11-16 (`MountPrefetch`): these mocks do not serve
    // mount-time prefetch; the client treats UNIMPLEMENTED as "not supported"
    // and falls back to ordinary RPCs.
    type MountPrefetchStream = std::pin::Pin<
        Box<
            dyn tokio_stream::Stream<
                    Item = std::result::Result<pb::MountPrefetchItem, Status>,
                > + Send
                + 'static,
        >,
    >;

    async fn mount_prefetch(
        &self,
        _: Request<pb::MountPrefetchRequest>,
    ) -> std::result::Result<Response<Self::MountPrefetchStream>, Status> {
        Err(Status::unimplemented("mock"))
    }

    // Additive v1 2026-11-17 (`AdminRpc`, snapshot control plane): this mock
    // does not serve admin RPCs; the daemon treats UNIMPLEMENTED as
    // "not supported" and keeps the data path unchanged.
    async fn admin_rpc(
        &self,
        _: Request<pb::AdminRpcRequest>,
    ) -> std::result::Result<Response<pb::AdminRpcReply>, Status> {
        Err(Status::unimplemented("mock"))
    }

    async fn who_am_i(
        &self,
        _: Request<pb::WhoAmIRequest>,
    ) -> std::result::Result<Response<pb::WhoAmIReply>, Status> {
        Ok(ok(pb::WhoAmIReply {
            errno: 0,
            message: String::new(),
            uid: 0,
            gid: 0,
            username: "root".into(),
        }))
    }

    async fn metadata_batch(
        &self,
        _: Request<pb::MetadataBatchRequest>,
    ) -> std::result::Result<Response<pb::MetadataBatchReply>, Status> {
        Err(Status::unimplemented("mock"))
    }

    async fn stat(
        &self,
        request: Request<pb::StatRequest>,
    ) -> std::result::Result<Response<pb::StatReply>, Status> {
        Ok(ok(pb::StatReply {
            errno: 0,
            message: String::new(),
            stat: Some(dir_stat(request.into_inner().ino.max(1))),
        }))
    }

    async fn lookup(
        &self,
        _: Request<pb::LookupRequest>,
    ) -> std::result::Result<Response<pb::LookupReply>, Status> {
        Ok(ok(pb::LookupReply {
            errno: 0,
            message: String::new(),
            stat: Some(dir_stat(2)),
        }))
    }

    async fn claim(
        &self,
        _: Request<pb::ClaimRequest>,
    ) -> std::result::Result<Response<pb::ClaimReply>, Status> {
        self.state.claim_calls.fetch_add(1, Ordering::SeqCst);
        Ok(ok(pb::ClaimReply {
            errno: libc::EBUSY,
            message: "claim root intersects an existing claim".into(),
            epoch: 0,
            lease_seconds: 0,
            granted_flags: 0,
        }))
    }

    async fn list(
        &self,
        _: Request<pb::ListRequest>,
    ) -> std::result::Result<Response<pb::ListReply>, Status> {
        Err(Status::unimplemented("mock"))
    }

    async fn create_open(
        &self,
        _: Request<pb::CreateOpenRequest>,
    ) -> std::result::Result<Response<pb::CreateOpenReply>, Status> {
        Err(Status::unimplemented("mock"))
    }

    async fn mkdir(
        &self,
        _: Request<pb::MkdirRequest>,
    ) -> std::result::Result<Response<pb::MkdirReply>, Status> {
        Err(Status::unimplemented("mock"))
    }

    async fn mknod(
        &self,
        _: Request<pb::MknodRequest>,
    ) -> std::result::Result<Response<pb::MknodReply>, Status> {
        Err(Status::unimplemented("mock"))
    }

    async fn symlink(
        &self,
        _: Request<pb::SymlinkRequest>,
    ) -> std::result::Result<Response<pb::SymlinkReply>, Status> {
        Err(Status::unimplemented("mock"))
    }

    async fn readlink(
        &self,
        _: Request<pb::ReadlinkRequest>,
    ) -> std::result::Result<Response<pb::ReadlinkReply>, Status> {
        Err(Status::unimplemented("mock"))
    }

    async fn open(
        &self,
        _: Request<pb::OpenRequest>,
    ) -> std::result::Result<Response<pb::OpenReply>, Status> {
        Err(Status::unimplemented("mock"))
    }

    async fn close(
        &self,
        _: Request<pb::CloseRequest>,
    ) -> std::result::Result<Response<pb::CloseReply>, Status> {
        Err(Status::unimplemented("mock"))
    }

    async fn truncate(
        &self,
        _: Request<pb::TruncateRequest>,
    ) -> std::result::Result<Response<pb::TruncateReply>, Status> {
        Err(Status::unimplemented("mock"))
    }

    async fn set_attr(
        &self,
        _: Request<pb::SetAttrRequest>,
    ) -> std::result::Result<Response<pb::SetAttrReply>, Status> {
        Err(Status::unimplemented("mock"))
    }

    async fn unlink(
        &self,
        _: Request<pb::UnlinkRequest>,
    ) -> std::result::Result<Response<pb::UnlinkReply>, Status> {
        Err(Status::unimplemented("mock"))
    }

    async fn rename(
        &self,
        _: Request<pb::RenameRequest>,
    ) -> std::result::Result<Response<pb::RenameReply>, Status> {
        Err(Status::unimplemented("mock"))
    }

    async fn link(
        &self,
        _: Request<pb::LinkRequest>,
    ) -> std::result::Result<Response<pb::LinkReply>, Status> {
        Err(Status::unimplemented("mock"))
    }

    async fn flush(
        &self,
        _: Request<pb::FlushRequest>,
    ) -> std::result::Result<Response<pb::FlushReply>, Status> {
        Err(Status::unimplemented("mock"))
    }

    async fn fsync(
        &self,
        _: Request<pb::FsyncRequest>,
    ) -> std::result::Result<Response<pb::FsyncReply>, Status> {
        Err(Status::unimplemented("mock"))
    }

    async fn fallocate(
        &self,
        _: Request<pb::FallocateRequest>,
    ) -> std::result::Result<Response<pb::FallocateReply>, Status> {
        Err(Status::unimplemented("mock"))
    }

    async fn lseek(
        &self,
        _: Request<pb::LseekRequest>,
    ) -> std::result::Result<Response<pb::LseekReply>, Status> {
        Err(Status::unimplemented("mock"))
    }

    async fn access(
        &self,
        _: Request<pb::AccessRequest>,
    ) -> std::result::Result<Response<pb::AccessReply>, Status> {
        Err(Status::unimplemented("mock"))
    }

    async fn stat_fs(
        &self,
        _: Request<pb::StatFsRequest>,
    ) -> std::result::Result<Response<pb::StatFsReply>, Status> {
        Err(Status::unimplemented("mock"))
    }

    async fn get_xattr(
        &self,
        _: Request<pb::XattrRequest>,
    ) -> std::result::Result<Response<pb::XattrReply>, Status> {
        Err(Status::unimplemented("mock"))
    }

    async fn set_xattr(
        &self,
        _: Request<pb::XattrSetRequest>,
    ) -> std::result::Result<Response<pb::XattrOpReply>, Status> {
        Err(Status::unimplemented("mock"))
    }

    async fn list_xattr(
        &self,
        _: Request<pb::XattrRequest>,
    ) -> std::result::Result<Response<pb::XattrListReply>, Status> {
        Err(Status::unimplemented("mock"))
    }

    async fn remove_xattr(
        &self,
        _: Request<pb::XattrRequest>,
    ) -> std::result::Result<Response<pb::XattrOpReply>, Status> {
        Err(Status::unimplemented("mock"))
    }

    async fn get_acl(
        &self,
        _: Request<pb::AclRequest>,
    ) -> std::result::Result<Response<pb::AclReply>, Status> {
        Err(Status::unimplemented("mock"))
    }

    async fn set_acl(
        &self,
        _: Request<pb::AclSetRequest>,
    ) -> std::result::Result<Response<pb::AclReply>, Status> {
        Err(Status::unimplemented("mock"))
    }

    async fn snapshot_create(
        &self,
        _: Request<pb::SnapshotCreateRequest>,
    ) -> std::result::Result<Response<pb::SnapshotOpReply>, Status> {
        Err(Status::unimplemented("mock"))
    }

    async fn snapshot_list(
        &self,
        _: Request<pb::SnapshotListRequest>,
    ) -> std::result::Result<Response<pb::SnapshotListReply>, Status> {
        Err(Status::unimplemented("mock"))
    }

    async fn snapshot_delete(
        &self,
        _: Request<pb::SnapshotDeleteRequest>,
    ) -> std::result::Result<Response<pb::SnapshotOpReply>, Status> {
        Err(Status::unimplemented("mock"))
    }

    async fn clone(
        &self,
        _: Request<pb::CloneRequest>,
    ) -> std::result::Result<Response<pb::CloneReply>, Status> {
        Err(Status::unimplemented("mock"))
    }

    async fn status(
        &self,
        _: Request<pb::StatusRequest>,
    ) -> std::result::Result<Response<pb::StatusReply>, Status> {
        Err(Status::unimplemented("mock"))
    }

    async fn claim_release(
        &self,
        _: Request<pb::ClaimReleaseRequest>,
    ) -> std::result::Result<Response<pb::ClaimReleaseReply>, Status> {
        Err(Status::unimplemented("mock"))
    }

    async fn tmpfile(
        &self,
        _: Request<pb::TmpfileRequest>,
    ) -> std::result::Result<Response<pb::CreateOpenReply>, Status> {
        Err(Status::unimplemented("mock"))
    }

    async fn clone_file(
        &self,
        _: Request<pb::CloneFileRequest>,
    ) -> std::result::Result<Response<pb::StatReply>, Status> {
        Err(Status::unimplemented("mock"))
    }

    async fn list_cookie(
        &self,
        _: Request<pb::ListCookieRequest>,
    ) -> std::result::Result<Response<pb::ListCookieReply>, Status> {
        Err(Status::unimplemented("mock"))
    }
}

struct Fixture {
    endpoint: String,
    mock: Mock,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    server: Option<thread::JoinHandle<()>>,
}

impl Fixture {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let mock = Mock::default();
        let service = pb::fuse_server::FuseServer::new(mock.clone());
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let server = thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(4)
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
                let _ = Server::builder()
                    .add_service(service)
                    .serve_with_incoming_shutdown(incoming, async {
                        let _ = shutdown_rx.await;
                    })
                    .await;
            });
        });
        Self {
            endpoint: format!("127.0.0.1:{port}"),
            mock,
            shutdown: Some(shutdown_tx),
            server: Some(server),
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        if let Some(server) = self.server.take() {
            let _ = server.join();
        }
    }
}

#[test]
fn a_conflicting_claim_fails_the_mount_immediately() {
    let fixture = Fixture::start();
    let meta = Arc::new(
        FuseClient::connect(
            &fixture.endpoint,
            String::new(),
            2,
            8,
            Duration::from_secs(3),
        )
        .unwrap(),
    );
    let data = Client::new(Config {
        raw_http_io: true,
        ..Config::default()
    })
    .unwrap();
    let started = Instant::now();
    let error = mount_with_profile_background_and_claim(
        meta,
        data,
        "/froot",
        Path::new("/tmp/dtfs-claim-busy-mountpoint"),
        64,
        false,
        CacheProfile::IsolatedWriteback {
            metadata_ttl: Duration::from_millis(100),
        },
        None,
        None,
        Some(7),
        MountPrefetchOptions::default(),
    )
    .unwrap_err();
    let elapsed = started.elapsed();
    assert_eq!(error.code, libc::EBUSY);
    assert!(
        error.message.contains("exclusive claim on /froot failed"),
        "{}",
        error.message
    );
    assert!(
        error.message.contains("intersects an existing claim"),
        "{}",
        error.message
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "conflicting claim took {elapsed:?}"
    );
    assert_eq!(
        fixture.mock.state.claim_calls.load(Ordering::SeqCst),
        1,
        "claim must fail fast without retry"
    );
}
