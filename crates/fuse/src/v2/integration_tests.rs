//! End-to-end live FUSE v2 integration tests exercising `DtfsFuseV2` against an
//! in-process pure-metadata gRPC + HTTP `/api/v1/direct/*` server backed by
//! `dtfs_core::fs::Fs`, with Direct-BOS writing strictly to a client-side local
//! BOS directory (verifying 0 bytes ever stored on the server!).

use super::abi::FUSE_READDIRPLUS;
use super::data_plane::DataPlaneMode;
use super::fs::{run_v2_async_with_ready, CoherenceMode, FuseV2Config};
use dtfs_client::pb;
use dtfs_client::pb::fuse_server::{Fuse, FuseServer};
use dtfs_clientd::{
    bos_pool::BosPool, cache::CacheManager, config::Config as ClientdConfig, dtf1,
    meta_client::MetaClient, metrics::Metrics as ClientdMetrics, write_buf::DataEngine,
};
use dtfs_core::direct::{
    DirectCheckDigestsReply, DirectCheckDigestsRequest, DirectCommitBatchRequest,
    DirectReadPlanBatchReply, DirectReadPlanBatchRequest, DirectStorageLayout,
    DirectUploadLeaseReply, DirectUploadLeaseRequest, DIRECT_CHECK_DIGESTS_PATH,
    DIRECT_COMMIT_BATCH_PATH, DIRECT_LAYOUT_PATH, DIRECT_MAX_PACK_BYTES,
    DIRECT_READ_PLAN_BATCH_PATH, DIRECT_UPLOAD_LEASE_PATH,
};
use dtfs_core::fs::Fs;
use dtfs_core::model::{Identity, Kind, Limits, DIGEST_XATTR};
use dtfs_core::storage::{Chunks, FileBackend};
use sha2::{Digest, Sha256};
use std::ffi::CString;
use std::fs::{self, File};
use std::io::Write;
use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, watch};
use tokio_stream::wrappers::TcpListenerStream;
use tonic::{Request, Response, Status};

const TEST_TOKEN: &str = "dtfs-v2-integration-token";

fn make_temp_dir(prefix: &str) -> PathBuf {
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("{prefix}-{pid}-{nanos}"));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn cpath(p: &Path) -> CString {
    CString::new(p.as_os_str().as_bytes()).expect("cpath")
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn root_identity() -> Identity {
    Identity {
        uid: unsafe { libc::geteuid() },
        gid: unsafe { libc::getegid() },
        groups: Vec::new(),
    }
}

fn kind_code(kind: &Kind) -> u32 {
    match kind {
        Kind::File => 1,
        Kind::Dir => 2,
        Kind::Symlink => 3,
        Kind::Fifo => 4,
        Kind::Socket => 5,
        Kind::Char => 6,
        Kind::Block => 7,
    }
}

fn to_pb_stat(fs: &Fs, ino: u64) -> dtfs_core::Result<pb::Stat> {
    let node = fs.inode(ino)?;
    let s = &node.stat;
    Ok(pb::Stat {
        ino: s.ino,
        size: s.size,
        mode: s.mode,
        uid: s.uid,
        gid: s.gid,
        nlink: s.nlink,
        kind: kind_code(&s.kind),
        rdev: s.rdev as u64,
        atime_ns: s.atime_ns,
        mtime_ns: s.mtime_ns,
        ctime_ns: s.ctime_ns,
        generation: node.generation,
        xattr_hint: if node.xattrs.is_empty() { 1 } else { 2 },
    })
}

struct MockMetaServer {
    fs: Arc<RwLock<Fs>>,
    id: Identity,
    clone_file_calls: Arc<AtomicU64>,
    claim_epoch: AtomicU64,
}

impl MockMetaServer {
    fn check_auth(&self, req_meta: &tonic::metadata::MetadataMap) -> Result<(), Status> {
        let ok = req_meta
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v == format!("Bearer {TEST_TOKEN}"));
        if ok {
            Ok(())
        } else {
            Err(Status::unauthenticated("missing or invalid bearer token"))
        }
    }
}

#[tonic::async_trait]
impl Fuse for MockMetaServer {
    async fn stat(&self, request: Request<pb::StatRequest>) -> Result<Response<pb::StatReply>, Status> {
        self.check_auth(request.metadata())?;
        let req = request.into_inner();
        let fs = self.fs.read().unwrap();
        let reply = match to_pb_stat(&fs, req.ino) {
            Ok(stat) => pb::StatReply {
                stat: Some(stat),
                ..Default::default()
            },
            Err(e) => pb::StatReply {
                errno: e.code,
                message: e.message,
                stat: None,
            },
        };
        Ok(Response::new(reply))
    }

    async fn lookup(
        &self,
        request: Request<pb::LookupRequest>,
    ) -> Result<Response<pb::LookupReply>, Status> {
        self.check_auth(request.metadata())?;
        let req = request.into_inner();
        let name = String::from_utf8(req.name).map_err(|_| Status::invalid_argument("utf8"))?;
        let fs = self.fs.read().unwrap();
        let reply = match fs.lookup_child(req.parent, &name, &self.id).and_then(|s| to_pb_stat(&fs, s.ino)) {
            Ok(stat) => pb::LookupReply {
                stat: Some(stat),
                ..Default::default()
            },
            Err(e) => pb::LookupReply {
                errno: e.code,
                message: e.message,
                stat: None,
            },
        };
        Ok(Response::new(reply))
    }

    async fn list(&self, request: Request<pb::ListRequest>) -> Result<Response<pb::ListReply>, Status> {
        self.check_auth(request.metadata())?;
        let req = request.into_inner();
        let fs = self.fs.read().unwrap();
        let reply = match fs.list_page(req.ino, req.offset, 1024 * 1024, &self.id) {
            Ok(page) => {
                let mut entries = Vec::with_capacity(page.len());
                for (name, stat) in page {
                    if let Ok(pb_s) = to_pb_stat(&fs, stat.ino) {
                        entries.push(pb::DirEntry {
                            name: name.into_bytes(),
                            stat: Some(pb_s),
                        });
                    }
                }
                pb::ListReply {
                    entries,
                    ..Default::default()
                }
            }
            Err(e) => pb::ListReply {
                errno: e.code,
                message: e.message,
                ..Default::default()
            },
        };
        Ok(Response::new(reply))
    }

    async fn list_cookie(
        &self,
        request: Request<pb::ListCookieRequest>,
    ) -> Result<Response<pb::ListCookieReply>, Status> {
        self.check_auth(request.metadata())?;
        let req = request.into_inner();
        let limit = if req.limit == 0 { 1024 } else { req.limit as usize };
        {
            let ready = self
                .fs
                .read()
                .unwrap()
                .cookie_index_ready(req.ino)
                .unwrap_or(false);
            if !ready {
                let _ = self.fs.write().unwrap().ensure_cookie_index(req.ino);
            }
        }
        let fs = self.fs.read().unwrap();
        let max_bytes = 4 + (limit + 1) * 331;
        let reply = match fs.list_cookie_page(req.ino, req.cookie, max_bytes, &self.id) {
            Ok(mut page) => {
                let eof = page.len() <= limit;
                if page.len() > limit {
                    page.truncate(limit);
                }
                let mut entries = Vec::with_capacity(page.len());
                for (name, stat, cookie) in page {
                    if let Ok(pb_s) = to_pb_stat(&fs, stat.ino) {
                        entries.push(pb::ListCookieEntry {
                            cookie,
                            name,
                            stat: Some(pb_s),
                        });
                    }
                }
                let next_cookie = entries.last().map_or(req.cookie, |e| e.cookie);
                pb::ListCookieReply {
                    entries,
                    next_cookie,
                    eof,
                    ..Default::default()
                }
            }
            Err(e) => pb::ListCookieReply {
                errno: e.code,
                message: e.message,
                ..Default::default()
            },
        };
        Ok(Response::new(reply))
    }

    async fn create_open(
        &self,
        request: Request<pb::CreateOpenRequest>,
    ) -> Result<Response<pb::CreateOpenReply>, Status> {
        self.check_auth(request.metadata())?;
        let req = request.into_inner();
        let name = String::from_utf8(req.name).map_err(|_| Status::invalid_argument("utf8"))?;
        let mut fs = self.fs.write().unwrap();
        let res = (|| -> dtfs_core::Result<(pb::Stat, u64, bool)> {
            let path = fs.child_path(req.parent, &name, &self.id)?;
            let (stat, created) = match fs.create(&path, Kind::File, req.mode & 0o7777, &self.id, None) {
                Ok(s) => (s, true),
                Err(e) if e.code == libc::EEXIST && (req.flags as i32 & libc::O_EXCL) == 0 => {
                    (fs.lookup_child(req.parent, &name, &self.id)?, false)
                }
                Err(e) => return Err(e),
            };
            let fh = fs.open(stat.ino, req.flags as i32, &self.id)?;
            Ok((to_pb_stat(&fs, stat.ino)?, fh, created))
        })();
        let reply = match res {
            Ok((stat, fh, created)) => pb::CreateOpenReply {
                stat: Some(stat),
                fh,
                created,
                ..Default::default()
            },
            Err(e) => pb::CreateOpenReply {
                errno: e.code,
                message: e.message,
                ..Default::default()
            },
        };
        Ok(Response::new(reply))
    }

    async fn tmpfile(
        &self,
        request: Request<pb::TmpfileRequest>,
    ) -> Result<Response<pb::CreateOpenReply>, Status> {
        self.check_auth(request.metadata())?;
        let req = request.into_inner();
        let mut fs = self.fs.write().unwrap();
        let res = (|| -> dtfs_core::Result<(pb::Stat, u64)> {
            let path = fs.child_path(req.parent, ".dtfs-unnamed", &self.id)?;
            let (ino, fh) = fs.create_stage(&path, &self.id)?;
            let mode = (req.mode & 0o7777) & !req.umask;
            let _ = fs.setattr(ino, Some(mode), None, None, None, None, &self.id)?;
            Ok((to_pb_stat(&fs, ino)?, fh))
        })();
        let reply = match res {
            Ok((stat, fh)) => pb::CreateOpenReply {
                stat: Some(stat),
                fh,
                created: true,
                ..Default::default()
            },
            Err(e) => pb::CreateOpenReply {
                errno: e.code,
                message: e.message,
                ..Default::default()
            },
        };
        Ok(Response::new(reply))
    }

    async fn mkdir(&self, request: Request<pb::MkdirRequest>) -> Result<Response<pb::MkdirReply>, Status> {
        self.check_auth(request.metadata())?;
        let req = request.into_inner();
        let name = String::from_utf8(req.name).map_err(|_| Status::invalid_argument("utf8"))?;
        let mut fs = self.fs.write().unwrap();
        let res = (|| -> dtfs_core::Result<pb::Stat> {
            let path = fs.child_path(req.parent, &name, &self.id)?;
            let s = fs.create(&path, Kind::Dir, req.mode & 0o7777, &self.id, None)?;
            to_pb_stat(&fs, s.ino)
        })();
        let reply = match res {
            Ok(stat) => pb::MkdirReply {
                stat: Some(stat),
                ..Default::default()
            },
            Err(e) => pb::MkdirReply {
                errno: e.code,
                message: e.message,
                ..Default::default()
            },
        };
        Ok(Response::new(reply))
    }

    async fn mknod(&self, request: Request<pb::MknodRequest>) -> Result<Response<pb::MknodReply>, Status> {
        self.check_auth(request.metadata())?;
        let req = request.into_inner();
        let name = String::from_utf8(req.name).map_err(|_| Status::invalid_argument("utf8"))?;
        let mut fs = self.fs.write().unwrap();
        let res = (|| -> dtfs_core::Result<pb::Stat> {
            let path = fs.child_path(req.parent, &name, &self.id)?;
            let kind = match req.mode & libc::S_IFMT {
                libc::S_IFIFO => Kind::Fifo,
                libc::S_IFSOCK => Kind::Socket,
                libc::S_IFCHR => Kind::Char,
                libc::S_IFBLK => Kind::Block,
                _ => Kind::File,
            };
            let s = fs.create_node(&path, kind, req.mode & 0o7777, req.rdev as u32, &self.id, None)?;
            to_pb_stat(&fs, s.ino)
        })();
        let reply = match res {
            Ok(stat) => pb::MknodReply {
                stat: Some(stat),
                ..Default::default()
            },
            Err(e) => pb::MknodReply {
                errno: e.code,
                message: e.message,
                ..Default::default()
            },
        };
        Ok(Response::new(reply))
    }

    async fn symlink(
        &self,
        request: Request<pb::SymlinkRequest>,
    ) -> Result<Response<pb::SymlinkReply>, Status> {
        self.check_auth(request.metadata())?;
        let req = request.into_inner();
        let name = String::from_utf8(req.name).map_err(|_| Status::invalid_argument("utf8"))?;
        let target = String::from_utf8(req.target).map_err(|_| Status::invalid_argument("utf8"))?;
        let mut fs = self.fs.write().unwrap();
        let res = (|| -> dtfs_core::Result<pb::Stat> {
            let path = fs.child_path(req.parent, &name, &self.id)?;
            let s = fs.create(&path, Kind::Symlink, 0o777, &self.id, Some(&target))?;
            to_pb_stat(&fs, s.ino)
        })();
        let reply = match res {
            Ok(stat) => pb::SymlinkReply {
                stat: Some(stat),
                ..Default::default()
            },
            Err(e) => pb::SymlinkReply {
                errno: e.code,
                message: e.message,
                ..Default::default()
            },
        };
        Ok(Response::new(reply))
    }

    async fn readlink(
        &self,
        request: Request<pb::ReadlinkRequest>,
    ) -> Result<Response<pb::ReadlinkReply>, Status> {
        self.check_auth(request.metadata())?;
        let req = request.into_inner();
        let fs = self.fs.read().unwrap();
        let reply = match fs.inode(req.ino) {
            Ok(n) if n.stat.kind == Kind::Symlink => pb::ReadlinkReply {
                target: n.target.as_bytes().to_vec(),
                ..Default::default()
            },
            Ok(_) => pb::ReadlinkReply {
                errno: libc::EINVAL,
                message: "not symlink".into(),
                ..Default::default()
            },
            Err(e) => pb::ReadlinkReply {
                errno: e.code,
                message: e.message,
                ..Default::default()
            },
        };
        Ok(Response::new(reply))
    }

    async fn open(&self, request: Request<pb::OpenRequest>) -> Result<Response<pb::OpenReply>, Status> {
        self.check_auth(request.metadata())?;
        let req = request.into_inner();
        let mut fs = self.fs.write().unwrap();
        let reply = match fs.open(req.ino, req.flags as i32, &self.id) {
            Ok(fh) => pb::OpenReply {
                fh,
                ..Default::default()
            },
            Err(e) => pb::OpenReply {
                errno: e.code,
                message: e.message,
                ..Default::default()
            },
        };
        Ok(Response::new(reply))
    }

    async fn close(&self, request: Request<pb::CloseRequest>) -> Result<Response<pb::CloseReply>, Status> {
        self.check_auth(request.metadata())?;
        let req = request.into_inner();
        let mut fs = self.fs.write().unwrap();
        let reply = match fs.close(req.fh, &self.id) {
            Ok(()) => pb::CloseReply::default(),
            Err(e) => pb::CloseReply {
                errno: e.code,
                message: e.message,
            },
        };
        Ok(Response::new(reply))
    }

    async fn truncate(
        &self,
        request: Request<pb::TruncateRequest>,
    ) -> Result<Response<pb::TruncateReply>, Status> {
        self.check_auth(request.metadata())?;
        let req = request.into_inner();
        let mut fs = self.fs.write().unwrap();
        let res = (|| -> dtfs_core::Result<pb::Stat> {
            fs.truncate_with_handle(req.ino, req.size, &self.id, (req.fh != 0).then_some(req.fh))?;
            to_pb_stat(&fs, req.ino)
        })();
        let reply = match res {
            Ok(stat) => pb::TruncateReply {
                stat: Some(stat),
                ..Default::default()
            },
            Err(e) => pb::TruncateReply {
                errno: e.code,
                message: e.message,
                ..Default::default()
            },
        };
        Ok(Response::new(reply))
    }

    async fn set_attr(
        &self,
        request: Request<pb::SetAttrRequest>,
    ) -> Result<Response<pb::SetAttrReply>, Status> {
        self.check_auth(request.metadata())?;
        let req = request.into_inner();
        let mut fs = self.fs.write().unwrap();
        let res = (|| -> dtfs_core::Result<pb::Stat> {
            if req.valid & 8 != 0 {
                fs.truncate_with_handle(
                    req.ino,
                    req.size,
                    &self.id,
                    (req.fh != 0).then_some(req.fh),
                )?;
            }
            let mode = (req.valid & 1 != 0).then_some(req.mode);
            let uid = (req.valid & 2 != 0).then_some(req.uid);
            let gid = (req.valid & 4 != 0).then_some(req.gid);
            let atime = (req.valid & 16 != 0).then_some(req.atime_ns);
            let mtime = (req.valid & 32 != 0).then_some(req.mtime_ns);
            if mode.is_some() || uid.is_some() || gid.is_some() || atime.is_some() || mtime.is_some() {
                fs.setattr(req.ino, mode, uid, gid, atime, mtime, &self.id)?;
            }
            to_pb_stat(&fs, req.ino)
        })();
        let reply = match res {
            Ok(stat) => pb::SetAttrReply {
                stat: Some(stat),
                ..Default::default()
            },
            Err(e) => pb::SetAttrReply {
                errno: e.code,
                message: e.message,
                ..Default::default()
            },
        };
        Ok(Response::new(reply))
    }

    async fn unlink(
        &self,
        request: Request<pb::UnlinkRequest>,
    ) -> Result<Response<pb::UnlinkReply>, Status> {
        self.check_auth(request.metadata())?;
        let req = request.into_inner();
        let name = String::from_utf8(req.name).map_err(|_| Status::invalid_argument("utf8"))?;
        let mut fs = self.fs.write().unwrap();
        let res = (|| -> dtfs_core::Result<()> {
            let path = fs.child_path(req.parent, &name, &self.id)?;
            fs.unlink(&path, req.directory, &self.id)
        })();
        let reply = match res {
            Ok(()) => pb::UnlinkReply::default(),
            Err(e) => pb::UnlinkReply {
                errno: e.code,
                message: e.message,
            },
        };
        Ok(Response::new(reply))
    }

    async fn rename(
        &self,
        request: Request<pb::RenameRequest>,
    ) -> Result<Response<pb::RenameReply>, Status> {
        self.check_auth(request.metadata())?;
        let req = request.into_inner();
        let old_name = String::from_utf8(req.old_name).map_err(|_| Status::invalid_argument("utf8"))?;
        let new_name = String::from_utf8(req.new_name).map_err(|_| Status::invalid_argument("utf8"))?;
        let mut fs = self.fs.write().unwrap();
        let res = (|| -> dtfs_core::Result<()> {
            let src = fs.child_path(req.old_parent, &old_name, &self.id)?;
            let dst = fs.child_path(req.new_parent, &new_name, &self.id)?;
            fs.rename(&src, &dst, req.flags, &self.id)
        })();
        let reply = match res {
            Ok(()) => pb::RenameReply::default(),
            Err(e) => pb::RenameReply {
                errno: e.code,
                message: e.message,
            },
        };
        Ok(Response::new(reply))
    }

    async fn link(&self, request: Request<pb::LinkRequest>) -> Result<Response<pb::LinkReply>, Status> {
        self.check_auth(request.metadata())?;
        let req = request.into_inner();
        let new_name = String::from_utf8(req.new_name).map_err(|_| Status::invalid_argument("utf8"))?;
        let mut fs = self.fs.write().unwrap();
        let res = (|| -> dtfs_core::Result<pb::Stat> {
            let dst = fs.child_path(req.new_parent, &new_name, &self.id)?;
            let stat = fs.link(req.ino, &dst, &self.id)?;
            to_pb_stat(&fs, stat.ino)
        })();
        let reply = match res {
            Ok(stat) => pb::LinkReply {
                stat: Some(stat),
                ..Default::default()
            },
            Err(e) => pb::LinkReply {
                errno: e.code,
                message: e.message,
                ..Default::default()
            },
        };
        Ok(Response::new(reply))
    }

    async fn flush(&self, request: Request<pb::FlushRequest>) -> Result<Response<pb::FlushReply>, Status> {
        self.check_auth(request.metadata())?;
        Ok(Response::new(pb::FlushReply::default()))
    }

    async fn fsync(&self, request: Request<pb::FsyncRequest>) -> Result<Response<pb::FsyncReply>, Status> {
        self.check_auth(request.metadata())?;
        Ok(Response::new(pb::FsyncReply::default()))
    }

    async fn fallocate(
        &self,
        request: Request<pb::FallocateRequest>,
    ) -> Result<Response<pb::FallocateReply>, Status> {
        self.check_auth(request.metadata())?;
        let req = request.into_inner();
        let mut fs = self.fs.write().unwrap();
        let reply = match fs.fallocate(
            req.ino,
            req.offset,
            req.length,
            req.mode as i32,
            &self.id,
        ) {
            Ok(()) => pb::FallocateReply::default(),
            Err(e) => pb::FallocateReply {
                errno: e.code,
                message: e.message,
            },
        };
        Ok(Response::new(reply))
    }

    async fn lseek(&self, request: Request<pb::LseekRequest>) -> Result<Response<pb::LseekReply>, Status> {
        self.check_auth(request.metadata())?;
        let req = request.into_inner();
        let fs = self.fs.read().unwrap();
        let reply = match fs.lseek(req.ino, req.offset, req.whence as i32) {
            Ok(offset) => pb::LseekReply {
                offset,
                ..Default::default()
            },
            Err(e) => pb::LseekReply {
                errno: e.code,
                message: e.message,
                ..Default::default()
            },
        };
        Ok(Response::new(reply))
    }

    async fn access(
        &self,
        request: Request<pb::AccessRequest>,
    ) -> Result<Response<pb::AccessReply>, Status> {
        self.check_auth(request.metadata())?;
        Ok(Response::new(pb::AccessReply::default()))
    }

    async fn stat_fs(
        &self,
        request: Request<pb::StatFsRequest>,
    ) -> Result<Response<pb::StatFsReply>, Status> {
        self.check_auth(request.metadata())?;
        Ok(Response::new(pb::StatFsReply {
            blocks: 1_000_000,
            bfree: 900_000,
            bavail: 900_000,
            files: 1_000_000,
            ffree: 999_000,
            bsize: 4096,
            namelen: 255,
            ..Default::default()
        }))
    }

    async fn get_xattr(
        &self,
        request: Request<pb::XattrRequest>,
    ) -> Result<Response<pb::XattrReply>, Status> {
        self.check_auth(request.metadata())?;
        let req = request.into_inner();
        let name = String::from_utf8(req.name).map_err(|_| Status::invalid_argument("utf8"))?;
        let fs = self.fs.read().unwrap();
        // Metadata-only mode: NEVER compute lazy user.sha256 on server!
        let reply = match fs.inode(req.ino) {
            Ok(node) => {
                if name == DIGEST_XATTR {
                    match node.xattrs.get(&name) {
                        Some(v) => pb::XattrReply {
                            value: v.clone(),
                            ..Default::default()
                        },
                        None => pb::XattrReply {
                            errno: libc::ENODATA,
                            message: "metadata_only: compute user.sha256 on client".into(),
                            ..Default::default()
                        },
                    }
                } else {
                    match node.xattrs.get(&name) {
                        Some(v) => pb::XattrReply {
                            value: v.clone(),
                            ..Default::default()
                        },
                        None => pb::XattrReply {
                            errno: libc::ENODATA,
                            message: "xattr not found".into(),
                            ..Default::default()
                        },
                    }
                }
            }
            Err(e) => pb::XattrReply {
                errno: e.code,
                message: e.message,
                ..Default::default()
            },
        };
        Ok(Response::new(reply))
    }

    async fn set_xattr(
        &self,
        request: Request<pb::XattrSetRequest>,
    ) -> Result<Response<pb::XattrOpReply>, Status> {
        self.check_auth(request.metadata())?;
        let req = request.into_inner();
        let name = String::from_utf8(req.name).map_err(|_| Status::invalid_argument("utf8"))?;
        let mut fs = self.fs.write().unwrap();
        let reply = match fs.set_xattr(req.ino, &name, Some(req.value), req.flags as i32, &self.id) {
            Ok(()) => pb::XattrOpReply::default(),
            Err(e) => pb::XattrOpReply {
                errno: e.code,
                message: e.message,
            },
        };
        Ok(Response::new(reply))
    }

    async fn list_xattr(
        &self,
        request: Request<pb::XattrRequest>,
    ) -> Result<Response<pb::XattrListReply>, Status> {
        self.check_auth(request.metadata())?;
        let req = request.into_inner();
        let fs = self.fs.read().unwrap();
        let reply = match fs.inode(req.ino) {
            Ok(node) => pb::XattrListReply {
                names: node.xattrs.keys().map(|k| k.as_bytes().to_vec()).collect(),
                ..Default::default()
            },
            Err(e) => pb::XattrListReply {
                errno: e.code,
                message: e.message,
                ..Default::default()
            },
        };
        Ok(Response::new(reply))
    }

    async fn remove_xattr(
        &self,
        request: Request<pb::XattrRequest>,
    ) -> Result<Response<pb::XattrOpReply>, Status> {
        self.check_auth(request.metadata())?;
        let req = request.into_inner();
        let name = String::from_utf8(req.name).map_err(|_| Status::invalid_argument("utf8"))?;
        let mut fs = self.fs.write().unwrap();
        let reply = match fs.set_xattr(req.ino, &name, None, 0, &self.id) {
            Ok(()) => pb::XattrOpReply::default(),
            Err(e) => pb::XattrOpReply {
                errno: e.code,
                message: e.message,
            },
        };
        Ok(Response::new(reply))
    }

    async fn clone_file(
        &self,
        request: Request<pb::CloneFileRequest>,
    ) -> Result<Response<pb::StatReply>, Status> {
        self.check_auth(request.metadata())?;
        let req = request.into_inner();
        self.clone_file_calls.fetch_add(1, Ordering::Relaxed);
        let mut fs = self.fs.write().unwrap();
        let res = (|| -> dtfs_core::Result<pb::Stat> {
            fs.clone_file_handle(
                req.src_ino,
                (req.src_fh != 0).then_some(req.src_fh),
                req.dst_ino,
                (req.dst_fh != 0).then_some(req.dst_fh),
                &self.id,
            )?;
            to_pb_stat(&fs, req.dst_ino)
        })();
        let reply = match res {
            Ok(stat) => pb::StatReply {
                stat: Some(stat),
                ..Default::default()
            },
            Err(e) => pb::StatReply {
                errno: e.code,
                message: e.message,
                ..Default::default()
            },
        };
        Ok(Response::new(reply))
    }

    async fn claim(&self, request: Request<pb::ClaimRequest>) -> Result<Response<pb::ClaimReply>, Status> {
        self.check_auth(request.metadata())?;
        let epoch = self.claim_epoch.fetch_add(1, Ordering::Relaxed) + 1;
        Ok(Response::new(pb::ClaimReply {
            epoch,
            lease_seconds: 60,
            granted_flags: 1,
            ..Default::default()
        }))
    }

    async fn claim_release(
        &self,
        request: Request<pb::ClaimReleaseRequest>,
    ) -> Result<Response<pb::ClaimReleaseReply>, Status> {
        self.check_auth(request.metadata())?;
        Ok(Response::new(pb::ClaimReleaseReply::default()))
    }

    async fn status(
        &self,
        request: Request<pb::StatusRequest>,
    ) -> Result<Response<pb::StatusReply>, Status> {
        self.check_auth(request.metadata())?;
        Ok(Response::new(pb::StatusReply {
            raw_http_io: true,
            raw_read_batch: true,
            raw_write_batch: true,
            generation: 1,
            extras_json: br#"{"direct_bos":true,"metadata_only":true}"#.to_vec(),
            ..Default::default()
        }))
    }

    async fn who_am_i(
        &self,
        request: Request<pb::WhoAmIRequest>,
    ) -> Result<Response<pb::WhoAmIReply>, Status> {
        self.check_auth(request.metadata())?;
        Ok(Response::new(pb::WhoAmIReply {
            uid: self.id.uid,
            gid: self.id.gid,
            username: "test".into(),
            ..Default::default()
        }))
    }

    async fn get_acl(&self, _r: Request<pb::AclRequest>) -> Result<Response<pb::AclReply>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn set_acl(&self, _r: Request<pb::AclSetRequest>) -> Result<Response<pb::AclReply>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn snapshot_create(
        &self,
        _r: Request<pb::SnapshotCreateRequest>,
    ) -> Result<Response<pb::SnapshotOpReply>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn snapshot_list(
        &self,
        _r: Request<pb::SnapshotListRequest>,
    ) -> Result<Response<pb::SnapshotListReply>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn snapshot_delete(
        &self,
        _r: Request<pb::SnapshotDeleteRequest>,
    ) -> Result<Response<pb::SnapshotOpReply>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn clone(&self, _r: Request<pb::CloneRequest>) -> Result<Response<pb::CloneReply>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn admin_rpc(
        &self,
        _r: Request<pb::AdminRpcRequest>,
    ) -> Result<Response<pb::AdminRpcReply>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn metadata_batch(
        &self,
        _r: Request<pb::MetadataBatchRequest>,
    ) -> Result<Response<pb::MetadataBatchReply>, Status> {
        Err(Status::unimplemented("unused"))
    }

    type MountPrefetchStream =
        Pin<Box<dyn tokio_stream::Stream<Item = Result<pb::MountPrefetchItem, Status>> + Send + 'static>>;
    async fn mount_prefetch(
        &self,
        _r: Request<pb::MountPrefetchRequest>,
    ) -> Result<Response<Self::MountPrefetchStream>, Status> {
        Err(Status::unimplemented("unused"))
    }
}

/// Minimal HTTP/1.1 pure-metadata server handling `/api/v1/direct/*` on `127.0.0.1:0`.
async fn spawn_direct_http_server(
    fs: Arc<RwLock<Fs>>,
    id: Identity,
) -> (SocketAddr, watch::Sender<bool>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind direct http");
    let addr = listener.local_addr().expect("direct http addr");
    let (tx, mut rx) = watch::channel(false);
    let lease_seq = Arc::new(AtomicU64::new(1));

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = rx.changed() => {
                    if *rx.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { continue };
                    let _ = stream.set_nodelay(true);
                    let fs_c = Arc::clone(&fs);
                    let id_c = id.clone();
                    let seq_c = Arc::clone(&lease_seq);
                    tokio::spawn(async move {
                        handle_direct_http_conn(stream, fs_c, id_c, seq_c).await;
                    });
                }
            }
        }
    });

    (addr, tx)
}

async fn handle_direct_http_conn(
    mut stream: TcpStream,
    fs: Arc<RwLock<Fs>>,
    id: Identity,
    lease_seq: Arc<AtomicU64>,
) {
    loop {
        let mut raw = Vec::with_capacity(4096);
        let mut chunk = [0u8; 4096];
        let header_end;
        loop {
            let Ok(n) = stream.read(&mut chunk).await else {
                return;
            };
            if n == 0 {
                return;
            }
            raw.extend_from_slice(&chunk[..n]);
            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                header_end = pos + 4;
                break;
            }
            if raw.len() > 64 * 1024 {
                return;
            }
        }

        let header_text = String::from_utf8_lossy(&raw[..header_end]);
        let mut lines = header_text.lines();
        let req_line = lines.next().unwrap_or("");
        let mut parts = req_line.split_whitespace();
        let method = parts.next().unwrap_or("");
        let path = parts.next().unwrap_or("").split('?').next().unwrap_or("");
        let mut content_len = 0usize;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                if k.eq_ignore_ascii_case("content-length") {
                    content_len = v.trim().parse().unwrap_or(0);
                }
            }
        }

        let mut body = raw[header_end..].to_vec();
        while body.len() < content_len {
            let need = content_len - body.len();
            let mut tmp = vec![0u8; need.min(65_536)];
            let Ok(n) = stream.read(&mut tmp).await else {
                return;
            };
            if n == 0 {
                return;
            }
            body.extend_from_slice(&tmp[..n]);
        }
        body.truncate(content_len);

        let (status, resp_body) = match (method, path) {
            ("GET", DIRECT_LAYOUT_PATH) => {
                let layout = DirectStorageLayout {
                    layout_epoch: 1,
                    chunk_bytes: 1024 * 1024,
                    max_pack_bytes: DIRECT_MAX_PACK_BYTES,
                    gc_grace_seconds: 900,
                    metadata_only: true,
                    targets: Vec::new(),
                    local_backend: None,
                };
                ("200 OK", serde_json::to_vec(&layout).unwrap())
            }
            ("POST", DIRECT_CHECK_DIGESTS_PATH) => {
                let req: DirectCheckDigestsRequest = serde_json::from_slice(&body).unwrap();
                let durable = fs
                    .read()
                    .unwrap()
                    .check_durable_digests(&req.digests)
                    .unwrap_or_default();
                (
                    "200 OK",
                    serde_json::to_vec(&DirectCheckDigestsReply { durable }).unwrap(),
                )
            }
            ("POST", DIRECT_UPLOAD_LEASE_PATH) => {
                let req: DirectUploadLeaseRequest = serde_json::from_slice(&body).unwrap();
                let lid = req.lease_id.unwrap_or_else(|| {
                    format!("lease-{}", lease_seq.fetch_add(1, Ordering::Relaxed))
                });
                let rep = DirectUploadLeaseReply {
                    lease_id: lid,
                    expires_at_ns: 4_102_444_800_000_000_000,
                    pinned_keys: req.keys.len(),
                };
                ("200 OK", serde_json::to_vec(&rep).unwrap())
            }
            ("POST", DIRECT_COMMIT_BATCH_PATH) => {
                let req: DirectCommitBatchRequest = serde_json::from_slice(&body).unwrap();
                match fs.write().unwrap().commit_data_batch(&req, &id) {
                    Ok(rep) => ("200 OK", serde_json::to_vec(&rep).unwrap()),
                    Err(e) => ("400 Bad Request", serde_json::to_vec(&e).unwrap()),
                }
            }
            ("POST", DIRECT_READ_PLAN_BATCH_PATH) => {
                let req: DirectReadPlanBatchRequest = serde_json::from_slice(&body).unwrap();
                match fs.read().unwrap().get_direct_read_plan_batch(&req.reads, &id) {
                    Ok(plans) => (
                        "200 OK",
                        serde_json::to_vec(&DirectReadPlanBatchReply { plans }).unwrap(),
                    ),
                    Err(e) => ("400 Bad Request", serde_json::to_vec(&e).unwrap()),
                }
            }
            _ => ("404 Not Found", b"{\"error\":\"not found\"}".to_vec()),
        };

        let header = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
            resp_body.len()
        );
        if stream.write_all(header.as_bytes()).await.is_err() {
            return;
        }
        if stream.write_all(&resp_body).await.is_err() {
            return;
        }
    }
}

async fn http_simple(addr: SocketAddr, method: &str, path: &str) -> String {
    let mut s = TcpStream::connect(addr).await.expect("connect http obs");
    let req = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n");
    s.write_all(req.as_bytes()).await.expect("write req");
    let mut out = String::new();
    s.read_to_string(&mut out).await.expect("read resp");
    out
}

fn count_files_recursive(dir: &Path) -> usize {
    let mut count = 0;
    if let Ok(rd) = fs::read_dir(dir) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() {
                count += count_files_recursive(&p);
            } else if p.is_file() {
                count += 1;
            }
        }
    }
    count
}

struct TestShutdownGuard {
    fuse_tx: watch::Sender<bool>,
    srv_tx: watch::Sender<bool>,
}

impl Drop for TestShutdownGuard {
    fn drop(&mut self) {
        let _ = self.fuse_tx.send(true);
        let _ = self.srv_tx.send(true);
    }
}

fn pick_free_port() -> SocketAddr {
    let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    l.local_addr().expect("local addr")
}

async fn spawn_mock_backend(
    workdir: &Path,
) -> (
    SocketAddr,
    SocketAddr,
    PathBuf,
    Arc<AtomicU64>,
    watch::Sender<bool>,
    tokio::task::JoinHandle<()>,
) {
    let server_objects_dir = workdir.join("server-objects");
    let server_cache_dir = workdir.join("server-cache");
    fs::create_dir_all(&server_objects_dir).unwrap();
    fs::create_dir_all(&server_cache_dir).unwrap();

    let limits = Limits::default();
    let backend = Arc::new(FileBackend::new(server_objects_dir.clone()).expect("FileBackend"));
    let chunks = Chunks::new(server_cache_dir, backend, limits.hot_bytes, limits.disk_bytes)
        .expect("Chunks");
    let mut core_fs = Fs::new(Arc::new(chunks), limits).expect("Fs");
    // Ensure root dir is owned by current euid/egid so unprivileged FUSE default_permissions allows writes!
    let id = root_identity();
    let _ = core_fs.setattr(
        1,
        Some(0o777),
        Some(id.uid),
        Some(id.gid),
        None,
        None,
        &Identity {
            uid: 0,
            gid: 0,
            groups: vec![],
        },
    );
    let fs_arc = Arc::new(RwLock::new(core_fs));
    let clone_file_calls = Arc::new(AtomicU64::new(0));

    // Spawn HTTP /api/v1/direct/* server
    let (http_addr, http_shutdown) = spawn_direct_http_server(Arc::clone(&fs_arc), id.clone()).await;

    // Spawn gRPC dtfs.fuse.v1.Fuse server
    let grpc_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind grpc");
    let grpc_addr = grpc_listener.local_addr().expect("grpc addr");
    let svc = MockMetaServer {
        fs: Arc::clone(&fs_arc),
        id,
        clone_file_calls: Arc::clone(&clone_file_calls),
        claim_epoch: AtomicU64::new(0),
    };
    let mut grpc_shutdown = http_shutdown.subscribe();
    let grpc_handle = tokio::spawn(async move {
        let incoming = TcpListenerStream::new(grpc_listener);
        let _ = tonic::transport::Server::builder()
            .add_service(FuseServer::new(svc))
            .serve_with_incoming_shutdown(incoming, async move {
                let _ = grpc_shutdown.changed().await;
            })
            .await;
    });

    (
        http_addr,
        grpc_addr,
        server_objects_dir,
        clone_file_calls,
        http_shutdown,
        grpc_handle,
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn live_dtfs_fuse_v2_end_to_end_embedded_direct_bos() {
    if !Path::new("/dev/fuse").exists() {
        eprintln!("skipping live DtfsFuseV2 test: /dev/fuse not present");
        return;
    }

    let workdir = make_temp_dir("dtfs-fuse-v2-e2e");
    let mp = workdir.join("mnt");
    let bos_dir = workdir.join("direct-bos");
    let cache_dir = workdir.join("client-cache");
    fs::create_dir_all(&mp).unwrap();
    fs::create_dir_all(&bos_dir).unwrap();
    fs::create_dir_all(&cache_dir).unwrap();

    let (http_addr, grpc_addr, server_objects_dir, clone_calls, srv_shutdown, grpc_handle) =
        spawn_mock_backend(&workdir).await;

    let metrics_addr = pick_free_port();
    let mut cfg = FuseV2Config::new(
        format!("http://{http_addr}"),
        format!("http://{grpc_addr}"),
        TEST_TOKEN,
        &mp,
        cache_dir.to_string_lossy().into_owned(),
    );
    cfg.clientd_config.local_backend = Some(bos_dir.to_string_lossy().into_owned());
    cfg.clientd_config.flush_interval_ms = 50;
    cfg.exclusive = true;
    cfg.fsync_memory = true;
    cfg.initial_coherence_mode = CoherenceMode::SingleWriter;
    cfg.fuse_workers = 4;
    cfg.metrics_listen = Some(metrics_addr);

    let (fuse_shutdown_tx, fuse_shutdown_rx) = watch::channel(false);
    let _guard = TestShutdownGuard {
        fuse_tx: fuse_shutdown_tx.clone(),
        srv_tx: srv_shutdown.clone(),
    };
    let (ready_tx, ready_rx) = oneshot::channel();
    let fuse_task = tokio::spawn(run_v2_async_with_ready(
        cfg,
        fuse_shutdown_rx,
        Some(ready_tx),
    ));

    let (handler, caps) = tokio::time::timeout(Duration::from_secs(10), ready_rx)
        .await
        .expect("FUSE v2 init timed out")
        .expect("FUSE v2 init channel closed");

    eprintln!("[e2e-v2] negotiated: {}", caps.summary_string());

    // 1. Verify exact `fuse.dtfs` mount identity
    let findmnt = Command::new("findmnt")
        .args(["-T"])
        .arg(&mp)
        .args(["-n", "-o", "FSTYPE"])
        .output()
        .expect("findmnt");
    assert_eq!(
        String::from_utf8_lossy(&findmnt.stdout).trim(),
        "fuse.dtfs"
    );

    // 2. Direct-BOS single-chunk (128 KiB) & multi-chunk (1.5 MiB) write + fsync + cold read
    let mp_clone = mp.clone();
    let small_payload: Vec<u8> = (0..(128 * 1024))
        .map(|i| ((i * 19 + 7) & 0xFF) as u8)
        .collect();
    let big_payload: Vec<u8> = (0..(1536 * 1024))
        .map(|i| ((i * 37 + 11) & 0xFF) as u8)
        .collect();

    let small_exp = small_payload.clone();
    let big_exp = big_payload.clone();
    tokio::task::spawn_blocking(move || {
        let mut f1 = File::create(mp_clone.join("small.bin")).expect("create small.bin");
        f1.write_all(&small_exp).expect("write small.bin");
        f1.sync_all().expect("fsync small.bin");

        let mut f2 = File::create(mp_clone.join("big.bin")).expect("create big.bin");
        f2.write_all(&big_exp).expect("write big.bin");
        f2.sync_all().expect("fsync big.bin");
    })
    .await
    .unwrap();

    // Drop client read caches via HTTP /debug/drop-cache, then verify cold read from direct BOS!
    let drop_resp = http_simple(metrics_addr, "POST", "/debug/drop-cache").await;
    assert!(drop_resp.starts_with("HTTP/1.1 200 OK"), "drop-cache: {drop_resp}");

    let mp_r = mp.clone();
    let small_exp2 = small_payload.clone();
    let big_exp2 = big_payload.clone();
    tokio::task::spawn_blocking(move || {
        assert_eq!(fs::read(mp_r.join("small.bin")).unwrap(), small_exp2);
        assert_eq!(fs::read(mp_r.join("big.bin")).unwrap(), big_exp2);
    })
    .await
    .unwrap();

    // 3. Verify ZERO bytes went to server storage, while Direct-BOS has uploaded packs!
    assert_eq!(
        count_files_recursive(&server_objects_dir),
        0,
        "dtfs-server backend must store ZERO file data bytes"
    );
    assert!(
        count_files_recursive(&bos_dir) > 0,
        "direct BOS directory must hold uploaded group-packs"
    );

    // 4. Client-side zero-server-data `user.sha256` (single-chunk 0-BOS-GET + multi-chunk)
    let expected_small_sha = sha256_hex(&small_payload);
    let expected_big_sha = sha256_hex(&big_payload);
    let mp_sha = mp.clone();
    let (got_small_sha, got_big_sha) = tokio::task::spawn_blocking(move || {
        let read_sha = |p: PathBuf| -> String {
            let cp = cpath(&p);
            let xname = CString::new(DIGEST_XATTR).unwrap();
            let sz = unsafe { libc::getxattr(cp.as_ptr(), xname.as_ptr(), std::ptr::null_mut(), 0) };
            assert_eq!(sz, 64, "user.sha256 size query must return 64");
            let mut buf = vec![0u8; 64];
            let n = unsafe {
                libc::getxattr(
                    cp.as_ptr(),
                    xname.as_ptr(),
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                )
            };
            assert_eq!(n, 64);
            String::from_utf8(buf).unwrap()
        };
        (
            read_sha(mp_sha.join("small.bin")),
            read_sha(mp_sha.join("big.bin")),
        )
    })
    .await
    .unwrap();
    assert_eq!(got_small_sha, expected_small_sha);
    assert_eq!(got_big_sha, expected_big_sha);
    assert!(
        handler
            .metrics()
            .xattr_sha256_zero_bos_hits
            .load(Ordering::Relaxed)
            >= 1,
        "single-chunk user.sha256 must hit zero-BOS-GET fast path"
    );

    // 5. O_TMPFILE + write + linkat publication AND unlinked O_TMPFILE discard
    if caps.supports_tmpfile {
        let mp_tmp = mp.clone();
        tokio::task::spawn_blocking(move || {
            let c_mp = cpath(&mp_tmp);
            // Case A: publish O_TMPFILE via linkat("/proc/self/fd/<fd>", AT_SYMLINK_FOLLOW)
            let fd = unsafe {
                libc::open(
                    c_mp.as_ptr(),
                    libc::O_TMPFILE | libc::O_RDWR,
                    0o644 as libc::c_uint,
                )
            };
            assert!(fd >= 0, "O_TMPFILE failed: {}", std::io::Error::last_os_error());
            let body = b"published-tmpfile-payload-12345";
            assert_eq!(
                unsafe { libc::pwrite(fd, body.as_ptr().cast(), body.len(), 0) } as usize,
                body.len()
            );
            let proc_fd = CString::new(format!("/proc/self/fd/{fd}")).unwrap();
            let dst = cpath(&mp_tmp.join("published_tmp.bin"));
            let rc = unsafe {
                libc::linkat(
                    libc::AT_FDCWD,
                    proc_fd.as_ptr(),
                    libc::AT_FDCWD,
                    dst.as_ptr(),
                    libc::AT_SYMLINK_FOLLOW,
                )
            };
            assert_eq!(rc, 0, "linkat O_TMPFILE failed: {}", std::io::Error::last_os_error());
            assert_eq!(unsafe { libc::fsync(fd) }, 0);
            unsafe { libc::close(fd) };
            assert_eq!(fs::read(mp_tmp.join("published_tmp.bin")).unwrap(), body);

            // Case B: anonymous unlinked O_TMPFILE closed without linking
            let fd2 = unsafe {
                libc::open(
                    c_mp.as_ptr(),
                    libc::O_TMPFILE | libc::O_RDWR,
                    0o600 as libc::c_uint,
                )
            };
            assert!(fd2 >= 0);
            assert_eq!(unsafe { libc::pwrite(fd2, b"ephemeral".as_ptr().cast(), 9, 0) }, 9);
            unsafe { libc::close(fd2) };
        })
        .await
        .unwrap();
    }

    // 6. copy_file_range O(1) COW full-file AND partial range copy
    let mp_cow = mp.clone();
    let small_exp3 = small_payload.clone();
    tokio::task::spawn_blocking(move || {
        // Full-file O(1) COW reflink via copy_file_range
        let src = File::open(mp_cow.join("small.bin")).unwrap();
        let dst = File::create(mp_cow.join("cow_full.bin")).unwrap();
        let mut off_in: libc::loff_t = 0;
        let mut off_out: libc::loff_t = 0;
        let n = unsafe {
            libc::copy_file_range(
                src.as_raw_fd(),
                &mut off_in,
                dst.as_raw_fd(),
                &mut off_out,
                small_exp3.len(),
                0,
            )
        };
        assert_eq!(n as usize, small_exp3.len());
        drop(dst);
        assert_eq!(fs::read(mp_cow.join("cow_full.bin")).unwrap(), small_exp3);

        // Partial range copy (middle 8192 bytes)
        let dst_p = File::create(mp_cow.join("partial_copy.bin")).unwrap();
        let mut p_in: libc::loff_t = 4096;
        let mut p_out: libc::loff_t = 0;
        let pn = unsafe {
            libc::copy_file_range(
                src.as_raw_fd(),
                &mut p_in,
                dst_p.as_raw_fd(),
                &mut p_out,
                8192,
                0,
            )
        };
        assert_eq!(pn, 8192);
        dst_p.sync_all().unwrap();
        drop(dst_p);
        assert_eq!(
            fs::read(mp_cow.join("partial_copy.bin")).unwrap(),
            &small_exp3[4096..4096 + 8192]
        );
    })
    .await
    .unwrap();
    assert!(
        clone_calls.load(Ordering::Relaxed) >= 1,
        "full-file copy_file_range must invoke O(1) COW CloneFile RPC"
    );

    // 7. statx, readdirplus, truncate + mtime barrier, syncfs
    let mp_ops = mp.clone();
    let supports_statx = caps.supports_statx;
    let small_len = small_payload.len() as u64;
    tokio::task::spawn_blocking(move || {
        if supports_statx {
            let mut stx: libc::statx = unsafe { std::mem::zeroed() };
            let c_p = cpath(&mp_ops.join("small.bin"));
            assert_eq!(
                unsafe {
                    libc::statx(
                        libc::AT_FDCWD,
                        c_p.as_ptr(),
                        libc::AT_STATX_FORCE_SYNC,
                        libc::STATX_BASIC_STATS,
                        &mut stx,
                    )
                },
                0
            );
            assert_eq!(stx.stx_size, small_len);
        }

        // Subdir + readdirplus
        fs::create_dir(mp_ops.join("dir_a")).unwrap();
        let mut names: Vec<String> = fs::read_dir(&mp_ops)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert!(names.contains(&"small.bin".to_owned()));
        assert!(names.contains(&"big.bin".to_owned()));
        assert!(names.contains(&"cow_full.bin".to_owned()));
        assert!(names.contains(&"dir_a".to_owned()));

        // Truncate + utimensat ordering barrier
        let tf_path = mp_ops.join("trunc_mtime.bin");
        {
            let mut f = File::create(&tf_path).unwrap();
            f.write_all(&vec![0xABu8; 4096]).unwrap();
            f.set_len(123).unwrap();
            let ts = [
                libc::timespec {
                    tv_sec: 1_700_000_000,
                    tv_nsec: 123_456_789,
                },
                libc::timespec {
                    tv_sec: 1_700_000_100,
                    tv_nsec: 987_654_321,
                },
            ];
            assert_eq!(unsafe { libc::futimens(f.as_raw_fd(), ts.as_ptr()) }, 0);
            f.sync_all().unwrap();
        }
        let meta = fs::metadata(&tf_path).unwrap();
        assert_eq!(meta.len(), 123);
        let mt = meta.modified().unwrap().duration_since(UNIX_EPOCH).unwrap();
        assert_eq!(mt.as_secs(), 1_700_000_100);
        assert_eq!(fs::read(&tf_path).unwrap(), vec![0xABu8; 123]);

        // syncfs(2)
        let dir_f = File::open(&mp_ops).unwrap();
        assert_eq!(unsafe { libc::syncfs(dir_f.as_raw_fd()) }, 0);
    })
    .await
    .unwrap();
    assert!(handler.metrics().op_count(FUSE_READDIRPLUS) > 0);

    // 8. HTTP observability endpoints (/healthz, /metrics, /debug/caps, /debug/flush)
    let health = http_simple(metrics_addr, "GET", "/healthz").await;
    assert!(health.ends_with("\r\n\r\nok\n"));

    let metrics = http_simple(metrics_addr, "GET", "/metrics").await;
    assert!(metrics.contains("dtfs_fuse_v2_op_total"));
    assert!(metrics.contains("dtfs_clientd_write_bytes_total"));
    assert!(metrics.contains("dtfs_clientd_pack_blobs_written_total"));

    let caps_json = http_simple(metrics_addr, "GET", "/debug/caps").await;
    assert!(caps_json.contains("\"coherence_mode\": \"single_writer\""));
    assert!(caps_json.contains("\"data_plane_mode\": \"embedded\""));

    let flush_resp = http_simple(metrics_addr, "POST", "/debug/flush").await;
    assert!(flush_resp.contains("\"flushed\":true"));

    // 9. Adaptive coherence hooks: recall_to_shared -> apply_full_resync -> promote_single_writer
    handler.recall_to_shared().await.expect("recall_to_shared");
    assert_eq!(handler.coherence_mode(), CoherenceMode::SharedCoherent);
    handler.apply_remote_invalidation(2, Some(1), Some("small.bin"));
    handler.apply_full_resync();
    handler.promote_single_writer();
    assert_eq!(handler.coherence_mode(), CoherenceMode::SingleWriter);

    // Final confirmation: server backend still holds ZERO files!
    assert_eq!(count_files_recursive(&server_objects_dir), 0);

    // 10. Clean unmount & shutdown
    let _ = fuse_shutdown_tx.send(true);
    let fuse_res = tokio::time::timeout(Duration::from_secs(10), fuse_task)
        .await
        .expect("fuse shutdown timed out")
        .expect("fuse join");
    assert!(fuse_res.is_ok(), "fuse session error: {:?}", fuse_res);

    let after = Command::new("findmnt")
        .args(["-T"])
        .arg(&mp)
        .args(["-n", "-o", "FSTYPE"])
        .output()
        .expect("findmnt after");
    assert_ne!(
        String::from_utf8_lossy(&after.stdout).trim(),
        "fuse.dtfs"
    );

    let _ = srv_shutdown.send(true);
    let _ = grpc_handle.await;
    let _ = fs::remove_dir_all(&workdir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn live_dtfs_fuse_v2_external_clientd_mode() {
    if !Path::new("/dev/fuse").exists() {
        eprintln!("skipping external clientd live test: /dev/fuse not present");
        return;
    }

    let workdir = make_temp_dir("dtfs-fuse-v2-ext");
    let mp = workdir.join("mnt");
    let bos_dir = workdir.join("direct-bos");
    let daemon_cache = workdir.join("daemon-cache");
    fs::create_dir_all(&mp).unwrap();
    fs::create_dir_all(&bos_dir).unwrap();
    fs::create_dir_all(&daemon_cache).unwrap();

    let (http_addr, grpc_addr, server_objects_dir, _clone_calls, srv_shutdown, grpc_handle) =
        spawn_mock_backend(&workdir).await;

    // Spin up a real in-process `dtfs-clientd` DTF1 listener on 127.0.0.1:0.
    let mut cd_cfg = ClientdConfig::for_embedded(
        format!("http://{http_addr}"),
        TEST_TOKEN,
        daemon_cache.to_string_lossy().into_owned(),
    );
    cd_cfg.local_backend = Some(bos_dir.to_string_lossy().into_owned());
    cd_cfg.normalize_embedded().unwrap();
    let cd_cfg = Arc::new(cd_cfg);
    let cd_metrics = Arc::new(ClientdMetrics::default());
    let cache = CacheManager::open(
        &daemon_cache,
        cd_cfg.ram_read_bytes,
        cd_cfg.disk_cache_bytes,
        Arc::clone(&cd_metrics),
    )
    .unwrap();
    let meta_http = Arc::new(
        MetaClient::new(
            cd_cfg.server_http.clone(),
            TEST_TOKEN.to_owned(),
            cd_cfg.read_plan_ttl_ms,
            Arc::clone(&cd_metrics),
        )
        .unwrap(),
    );
    let layout = meta_http.get_layout().await.unwrap();
    let bos = Arc::new(
        BosPool::from_config_and_layout(&cd_cfg, &layout, Arc::clone(&cd_metrics)).unwrap(),
    );
    let engine = DataEngine::new(
        Arc::clone(&cd_cfg),
        meta_http,
        bos,
        cache,
        Arc::clone(&cd_metrics),
        layout.max_pack_bytes,
    )
    .unwrap();

    let dtf1_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dtf1_addr = dtf1_listener.local_addr().unwrap();
    let dtf1_shutdown = srv_shutdown.subscribe();
    let dtf1_task = tokio::spawn(async move {
        let _ = dtf1::serve_listener(
            dtf1_listener,
            engine,
            Arc::new(TEST_TOKEN.to_owned()),
            dtf1_shutdown,
        )
        .await;
    });

    // Mount DtfsFuseV2 pointing at the external DTF1 data plane!
    let mut cfg = FuseV2Config::new(
        format!("http://{http_addr}"),
        format!("http://{grpc_addr}"),
        TEST_TOKEN,
        &mp,
        daemon_cache.to_string_lossy().into_owned(),
    );
    cfg.data_plane_mode = DataPlaneMode::ExternalClientd(dtf1_addr);
    cfg.fsync_memory = true;
    cfg.initial_coherence_mode = CoherenceMode::SingleWriter;
    cfg.fuse_workers = 2;

    let (fuse_shutdown_tx, fuse_shutdown_rx) = watch::channel(false);
    let _guard = TestShutdownGuard {
        fuse_tx: fuse_shutdown_tx.clone(),
        srv_tx: srv_shutdown.clone(),
    };
    let (ready_tx, ready_rx) = oneshot::channel();
    let fuse_task = tokio::spawn(run_v2_async_with_ready(
        cfg,
        fuse_shutdown_rx,
        Some(ready_tx),
    ));

    let (_handler, _caps) = tokio::time::timeout(Duration::from_secs(10), ready_rx)
        .await
        .expect("external FUSE v2 init timed out")
        .expect("external FUSE v2 init closed");

    let payload: Vec<u8> = (0..(96 * 1024))
        .map(|i| ((i * 13 + 5) & 0xFF) as u8)
        .collect();
    let expected_sha = sha256_hex(&payload);

    let mp_w = mp.clone();
    let payload_w = payload.clone();
    let got_sha = tokio::task::spawn_blocking(move || {
        let path = mp_w.join("ext_file.bin");
        {
            let mut f = File::create(&path).unwrap();
            f.write_all(&payload_w).unwrap();
            f.sync_all().unwrap();
        }
        assert_eq!(fs::read(&path).unwrap(), payload_w);

        let cp = cpath(&path);
        let xname = CString::new(DIGEST_XATTR).unwrap();
        let mut buf = vec![0u8; 64];
        let n = unsafe {
            libc::getxattr(
                cp.as_ptr(),
                xname.as_ptr(),
                buf.as_mut_ptr().cast(),
                buf.len(),
            )
        };
        assert_eq!(n, 64);
        String::from_utf8(buf).unwrap()
    })
    .await
    .unwrap();

    assert_eq!(got_sha, expected_sha);
    assert_eq!(count_files_recursive(&server_objects_dir), 0);

    let _ = fuse_shutdown_tx.send(true);
    let fuse_res = tokio::time::timeout(Duration::from_secs(10), fuse_task)
        .await
        .expect("external fuse shutdown timed out")
        .expect("external fuse join");
    assert!(fuse_res.is_ok(), "external fuse error: {:?}", fuse_res);

    let _ = srv_shutdown.send(true);
    let _ = dtf1_task.await;
    let _ = grpc_handle.await;
    let _ = fs::remove_dir_all(&workdir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn live_dtfs_fuse_v2_subtree_unlink_open_hardlink_and_fallocate() {
    if !Path::new("/dev/fuse").exists() {
        eprintln!("skipping subtree/POSIX live test: /dev/fuse not present");
        return;
    }

    let workdir = make_temp_dir("dtfs-fuse-v2-posix");
    let mp = workdir.join("mnt");
    let bos_dir = workdir.join("direct-bos");
    let cache_dir = workdir.join("client-cache");
    fs::create_dir_all(&mp).unwrap();
    fs::create_dir_all(&bos_dir).unwrap();
    fs::create_dir_all(&cache_dir).unwrap();

    let (http_addr, grpc_addr, server_objects_dir, _clone_calls, srv_shutdown, grpc_handle) =
        spawn_mock_backend(&workdir).await;

    // Pre-create subtree `/sub/ws` via gRPC FuseClient so we test non-root `root_path` mounting.
    let setup_client = dtfs_client::FuseClient::connect_with_handle(
        &format!("http://{grpc_addr}"),
        TEST_TOKEN.to_owned(),
        Duration::from_secs(10),
        1,
        8,
        tokio::runtime::Handle::current(),
    )
    .unwrap();
    let sub = setup_client
        .async_mkdir(1, b"sub", 0o755, unsafe { libc::geteuid() }, unsafe { libc::getegid() })
        .await
        .unwrap();
    let _ws = setup_client
        .async_mkdir(sub.ino, b"ws", 0o755, unsafe { libc::geteuid() }, unsafe { libc::getegid() })
        .await
        .unwrap();

    let mut cfg = FuseV2Config::new(
        format!("http://{http_addr}"),
        format!("http://{grpc_addr}"),
        TEST_TOKEN,
        &mp,
        cache_dir.to_string_lossy().into_owned(),
    );
    cfg.root_path = "/sub/ws".to_owned();
    cfg.clientd_config.local_backend = Some(bos_dir.to_string_lossy().into_owned());
    cfg.fsync_memory = true;
    cfg.initial_coherence_mode = CoherenceMode::SingleWriter;
    cfg.fuse_workers = 2;

    let (fuse_shutdown_tx, fuse_shutdown_rx) = watch::channel(false);
    let _guard = TestShutdownGuard {
        fuse_tx: fuse_shutdown_tx.clone(),
        srv_tx: srv_shutdown.clone(),
    };
    let (ready_tx, ready_rx) = oneshot::channel();
    let fuse_task = tokio::spawn(run_v2_async_with_ready(
        cfg,
        fuse_shutdown_rx,
        Some(ready_tx),
    ));

    let (handler, _caps) = tokio::time::timeout(Duration::from_secs(10), ready_rx)
        .await
        .expect("subtree fuse init timed out")
        .expect("subtree fuse init closed");
    assert_ne!(handler.remote_root_ino(), 1, "subtree mount must map FUSE_ROOT_ID to /sub/ws");

    let mp_t = mp.clone();
    tokio::task::spawn_blocking(move || {
        // 1. Unlink-while-open: write -> unlink -> keep reading -> close
        let uwo = mp_t.join("unlink_open.bin");
        {
            let mut f = std::fs::OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .open(&uwo)
                .unwrap();
            f.write_all(b"survives-unlink-while-open").unwrap();
            fs::remove_file(&uwo).unwrap();
            assert!(!uwo.exists());
            let mut buf = [0u8; 26];
            let nr = unsafe { libc::pread(f.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
            assert_eq!(nr, 26);
            assert_eq!(&buf, b"survives-unlink-while-open");
        }

        // 2. Hard link + unlink of original preserves data & xattrs
        let orig = mp_t.join("orig.bin");
        let hlink = mp_t.join("hlink.bin");
        fs::write(&orig, b"hardlink-content-123456").unwrap();
        fs::hard_link(&orig, &hlink).unwrap();
        fs::remove_file(&orig).unwrap();
        assert_eq!(fs::read(&hlink).unwrap(), b"hardlink-content-123456");

        // 3. Symlink + readlink + rename overwrite
        let sym = mp_t.join("sym.lnk");
        std::os::unix::fs::symlink("hlink.bin", &sym).unwrap();
        assert_eq!(fs::read_link(&sym).unwrap(), PathBuf::from("hlink.bin"));
        let repl = mp_t.join("replacement.bin");
        fs::write(&repl, b"replaced").unwrap();
        fs::rename(&repl, &hlink).unwrap();
        assert_eq!(fs::read(&hlink).unwrap(), b"replaced");

        // 4. fallocate(FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE) + lseek(SEEK_DATA / SEEK_HOLE)
        // Full 1 MiB chunk hole-punch exercises DataEngine barrier flush + server fallocate + async inval!
        let sparse = mp_t.join("sparse.bin");
        {
            let mut f = std::fs::OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .open(&sparse)
                .unwrap();
            f.write_all(&vec![0xCCu8; 1024 * 1024 + 4096]).unwrap();
            f.sync_all().unwrap();
            assert_eq!(
                unsafe {
                    libc::fallocate(
                        f.as_raw_fd(),
                        libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
                        0,
                        1024 * 1024,
                    )
                },
                0,
                "fallocate punch hole failed: {}",
                std::io::Error::last_os_error()
            );
            let hole = unsafe { libc::lseek(f.as_raw_fd(), 0, libc::SEEK_HOLE) };
            assert_eq!(hole, 0);
            let data_off = unsafe { libc::lseek(f.as_raw_fd(), 0, libc::SEEK_DATA) };
            assert_eq!(data_off, 1024 * 1024);
        }
        let sparse_read = fs::read(&sparse).unwrap();
        assert_eq!(sparse_read.len(), 1024 * 1024 + 4096);
        assert!(sparse_read[..4096].iter().all(|&b| b == 0));
        assert!(sparse_read[1024 * 1024..].iter().all(|&b| b == 0xCC));

        // 5. Custom xattr set/get/list/remove
        let cp = cpath(&hlink);
        let xn = CString::new("user.custom").unwrap();
        let xv = b"val42";
        assert_eq!(
            unsafe { libc::setxattr(cp.as_ptr(), xn.as_ptr(), xv.as_ptr().cast(), xv.len(), 0) },
            0
        );
        let mut lbuf = vec![0u8; 256];
        let llen = unsafe { libc::listxattr(cp.as_ptr(), lbuf.as_mut_ptr().cast(), lbuf.len()) };
        assert!(llen > 0);
        assert!(String::from_utf8_lossy(&lbuf[..llen as usize]).contains("user.custom"));
        assert_eq!(unsafe { libc::removexattr(cp.as_ptr(), xn.as_ptr()) }, 0);
    })
    .await
    .unwrap();

    assert_eq!(count_files_recursive(&server_objects_dir), 0);

    let _ = fuse_shutdown_tx.send(true);
    let fuse_res = tokio::time::timeout(Duration::from_secs(10), fuse_task)
        .await
        .expect("subtree fuse shutdown timed out")
        .expect("subtree fuse join");
    assert!(fuse_res.is_ok(), "subtree fuse error: {:?}", fuse_res);

    let _ = srv_shutdown.send(true);
    let _ = grpc_handle.await;
    let _ = fs::remove_dir_all(&workdir);
}
