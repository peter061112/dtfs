//! Live Linux 6.x in-memory loopback FUSE mount test exercising `fuse.dtfs`,
//! `FUSE_INIT_EXT`, `FUSE_DEV_IOC_CLONE`, `FUSE_WRITEBACK_CACHE`, `FUSE_MAX_PAGES`,
//! zero-copy `splice(2)`, `FUSE_STATX`, `FUSE_READDIRPLUS`, `FUSE_TMPFILE`,
//! `FUSE_SYNCFS`, `FUSE_COPY_FILE_RANGE`, xattrs, symlinks, and `FUSE_NOTIFY_*`.

use super::abi::{
    mode_to_dtype, DirentBuf, FuseAccessIn, FuseAttr, FuseAttrOut, FuseCopyFileRangeIn,
    FuseCreateIn, FuseCreateOut, FuseEntryOut, FuseFallocateIn, FuseFlushIn, FuseFsyncIn,
    FuseGetattrIn, FuseKstatfs, FuseLseekIn, FuseMkdirIn, FuseOpenIn, FuseOpenOut,
    FuseReadIn, FuseReleaseIn, FuseSetattrIn, FuseSetxattrIn, FuseStatx, FuseStatxIn,
    FuseStatxOut, FuseSxTime, FuseWriteIn, NegotiatedCaps, FATTR_MODE, FATTR_MTIME, FATTR_SIZE,
    FOPEN_KEEP_CACHE, FUSE_COPY_FILE_RANGE, FUSE_READDIRPLUS, FUSE_ROOT_ID, FUSE_STATX,
    FUSE_SYNCFS, FUSE_TMPFILE, STATX_BASIC_STATS,
};
use super::dev_fuse::{
    BoxFuture, FuseHandler, FuseNotifier, FuseSession, FuseSessionConfig, ReadReply,
    RequestContext, XattrReply,
};
use super::metrics::FuseV2Metrics;
use super::mount::{FuseMount, MountConfig};
use bytes::Bytes;
use std::collections::HashMap;
use std::ffi::CString;
use std::fs::{self, File};
use std::io::Write;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{oneshot, watch};

const SPLICE_FILE_INO: u64 = 2;
const SPLICE_FILE_NAME: &str = "splice_source.bin";

#[derive(Clone)]
struct MemNode {
    ino: u64,
    mode: u32,
    nlink: u32,
    uid: u32,
    gid: u32,
    data: Vec<u8>,
    symlink_target: Option<Vec<u8>>,
    children: HashMap<String, u64>,
    xattrs: HashMap<String, Vec<u8>>,
    mtime_sec: u64,
    mtime_nsec: u32,
}

impl MemNode {
    fn to_attr(&self, override_size: Option<u64>) -> FuseAttr {
        let size = override_size.unwrap_or(self.data.len() as u64);
        FuseAttr {
            ino: self.ino,
            size,
            blocks: size.div_ceil(512),
            atime: self.mtime_sec,
            mtime: self.mtime_sec,
            ctime: self.mtime_sec,
            atimensec: self.mtime_nsec,
            mtimensec: self.mtime_nsec,
            ctimensec: self.mtime_nsec,
            mode: self.mode,
            nlink: self.nlink,
            uid: self.uid,
            gid: self.gid,
            rdev: 0,
            blksize: 4096,
            flags: 0,
        }
    }

    fn to_statx(&self, override_size: Option<u64>) -> FuseStatx {
        let a = self.to_attr(override_size);
        FuseStatx {
            mask: STATX_BASIC_STATS,
            blksize: a.blksize,
            attributes: 0,
            nlink: a.nlink,
            uid: a.uid,
            gid: a.gid,
            mode: a.mode as u16,
            spare0: [0],
            ino: a.ino,
            size: a.size,
            blocks: a.blocks,
            attributes_mask: 0,
            atime: FuseSxTime {
                tv_sec: a.atime as i64,
                tv_nsec: a.atimensec,
                reserved: 0,
            },
            btime: FuseSxTime::default(),
            ctime: FuseSxTime {
                tv_sec: a.ctime as i64,
                tv_nsec: a.ctimensec,
                reserved: 0,
            },
            mtime: FuseSxTime {
                tv_sec: a.mtime as i64,
                tv_nsec: a.mtimensec,
                reserved: 0,
            },
            rdev_major: 0,
            rdev_minor: 0,
            dev_major: 0,
            dev_minor: 0,
            spare2: [0; 14],
        }
    }
}

struct MemState {
    next_ino: u64,
    next_fh: u64,
    nodes: HashMap<u64, MemNode>,
}

struct MockMemFs {
    state: Mutex<MemState>,
    splice_backing_path: PathBuf,
    splice_backing_size: u64,
    syncfs_calls: AtomicU64,
    forgotten_inodes: Mutex<HashMap<u64, u64>>,
    init_tx: Mutex<Option<oneshot::Sender<(NegotiatedCaps, FuseNotifier)>>>,
}

impl MockMemFs {
    fn new(
        splice_backing_path: PathBuf,
        splice_backing_size: u64,
        init_tx: oneshot::Sender<(NegotiatedCaps, FuseNotifier)>,
    ) -> Self {
        let uid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();

        let mut root_children = HashMap::new();
        root_children.insert(SPLICE_FILE_NAME.to_string(), SPLICE_FILE_INO);

        let mut nodes = HashMap::new();
        nodes.insert(
            FUSE_ROOT_ID,
            MemNode {
                ino: FUSE_ROOT_ID,
                mode: libc::S_IFDIR | 0o755,
                nlink: 2,
                uid,
                gid,
                data: Vec::new(),
                symlink_target: None,
                children: root_children,
                xattrs: HashMap::new(),
                mtime_sec: now.as_secs(),
                mtime_nsec: now.subsec_nanos(),
            },
        );
        nodes.insert(
            SPLICE_FILE_INO,
            MemNode {
                ino: SPLICE_FILE_INO,
                mode: libc::S_IFREG | 0o444,
                nlink: 1,
                uid,
                gid,
                data: Vec::new(),
                symlink_target: None,
                children: HashMap::new(),
                xattrs: HashMap::new(),
                mtime_sec: now.as_secs(),
                mtime_nsec: now.subsec_nanos(),
            },
        );

        Self {
            state: Mutex::new(MemState {
                next_ino: 10,
                next_fh: 100,
                nodes,
            }),
            splice_backing_path,
            splice_backing_size,
            syncfs_calls: AtomicU64::new(0),
            forgotten_inodes: Mutex::new(HashMap::new()),
            init_tx: Mutex::new(Some(init_tx)),
        }
    }

    fn size_override(&self, ino: u64) -> Option<u64> {
        if ino == SPLICE_FILE_INO {
            Some(self.splice_backing_size)
        } else {
            None
        }
    }

    fn make_entry(&self, node: &MemNode) -> FuseEntryOut {
        FuseEntryOut {
            nodeid: node.ino,
            generation: 1,
            entry_valid: 1,
            attr_valid: 1,
            entry_valid_nsec: 0,
            attr_valid_nsec: 0,
            attr: node.to_attr(self.size_override(node.ino)),
        }
    }
}

impl FuseHandler for MockMemFs {
    fn init_done(&self, caps: &NegotiatedCaps, notifier: FuseNotifier) {
        if let Some(tx) = self.init_tx.lock().unwrap().take() {
            let _ = tx.send((caps.clone(), notifier));
        }
    }

    fn forget(&self, nodeid: u64, nlookup: u64) {
        *self
            .forgotten_inodes
            .lock()
            .unwrap()
            .entry(nodeid)
            .or_insert(0) += nlookup;
    }

    fn lookup(&self, ctx: RequestContext, name: Vec<u8>) -> BoxFuture<'_, Result<FuseEntryOut, i32>> {
        Box::pin(async move {
            let name_str = String::from_utf8(name).map_err(|_| libc::EINVAL)?;
            let st = self.state.lock().unwrap();
            let dir = st.nodes.get(&ctx.nodeid).ok_or(libc::ENOENT)?;
            let child_ino = *dir.children.get(&name_str).ok_or(libc::ENOENT)?;
            let child = st.nodes.get(&child_ino).ok_or(libc::ENOENT)?;
            Ok(self.make_entry(child))
        })
    }

    fn getattr(
        &self,
        ctx: RequestContext,
        _req: FuseGetattrIn,
    ) -> BoxFuture<'_, Result<FuseAttrOut, i32>> {
        Box::pin(async move {
            let st = self.state.lock().unwrap();
            let node = st.nodes.get(&ctx.nodeid).ok_or(libc::ENOENT)?;
            Ok(FuseAttrOut {
                attr_valid: 1,
                attr_valid_nsec: 0,
                dummy: 0,
                attr: node.to_attr(self.size_override(node.ino)),
            })
        })
    }

    fn statx(
        &self,
        ctx: RequestContext,
        _req: FuseStatxIn,
    ) -> BoxFuture<'_, Result<FuseStatxOut, i32>> {
        Box::pin(async move {
            let st = self.state.lock().unwrap();
            let node = st.nodes.get(&ctx.nodeid).ok_or(libc::ENOENT)?;
            Ok(FuseStatxOut {
                attr_valid: 1,
                attr_valid_nsec: 0,
                flags: 0,
                spare: [0; 2],
                stat: node.to_statx(self.size_override(node.ino)),
            })
        })
    }

    fn setattr(
        &self,
        ctx: RequestContext,
        req: FuseSetattrIn,
    ) -> BoxFuture<'_, Result<FuseAttrOut, i32>> {
        Box::pin(async move {
            let mut st = self.state.lock().unwrap();
            let node = st.nodes.get_mut(&ctx.nodeid).ok_or(libc::ENOENT)?;
            if (req.valid & FATTR_SIZE) != 0 {
                node.data.resize(req.size as usize, 0);
            }
            if (req.valid & FATTR_MODE) != 0 {
                node.mode = (node.mode & libc::S_IFMT) | (req.mode & 0o7777);
            }
            if (req.valid & FATTR_MTIME) != 0 {
                node.mtime_sec = req.mtime;
                node.mtime_nsec = req.mtimensec;
            }
            let attr = node.to_attr(self.size_override(node.ino));
            Ok(FuseAttrOut {
                attr_valid: 1,
                attr_valid_nsec: 0,
                dummy: 0,
                attr,
            })
        })
    }

    fn create(
        &self,
        ctx: RequestContext,
        req: FuseCreateIn,
        name: Vec<u8>,
    ) -> BoxFuture<'_, Result<FuseCreateOut, i32>> {
        Box::pin(async move {
            let name_str = String::from_utf8(name).map_err(|_| libc::EINVAL)?;
            let mut st = self.state.lock().unwrap();
            let ino = st.next_ino;
            st.next_ino += 1;
            let fh = st.next_fh;
            st.next_fh += 1;
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default();
            let node = MemNode {
                ino,
                mode: libc::S_IFREG | (req.mode & 0o7777),
                nlink: 1,
                uid: ctx.uid,
                gid: ctx.gid,
                data: Vec::new(),
                symlink_target: None,
                children: HashMap::new(),
                xattrs: HashMap::new(),
                mtime_sec: now.as_secs(),
                mtime_nsec: now.subsec_nanos(),
            };
            let entry = self.make_entry(&node);
            st.nodes.insert(ino, node);
            let dir = st.nodes.get_mut(&ctx.nodeid).ok_or(libc::ENOENT)?;
            dir.children.insert(name_str, ino);
            Ok(FuseCreateOut {
                entry,
                open: FuseOpenOut {
                    fh,
                    open_flags: FOPEN_KEEP_CACHE,
                    backing_id: 0,
                },
            })
        })
    }

    fn tmpfile(
        &self,
        ctx: RequestContext,
        req: FuseCreateIn,
    ) -> BoxFuture<'_, Result<FuseCreateOut, i32>> {
        Box::pin(async move {
            let mut st = self.state.lock().unwrap();
            let ino = st.next_ino;
            st.next_ino += 1;
            let fh = st.next_fh;
            st.next_fh += 1;
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default();
            let node = MemNode {
                ino,
                mode: libc::S_IFREG | (req.mode & 0o7777),
                nlink: 0,
                uid: ctx.uid,
                gid: ctx.gid,
                data: Vec::new(),
                symlink_target: None,
                children: HashMap::new(),
                xattrs: HashMap::new(),
                mtime_sec: now.as_secs(),
                mtime_nsec: now.subsec_nanos(),
            };
            let entry = self.make_entry(&node);
            st.nodes.insert(ino, node);
            Ok(FuseCreateOut {
                entry,
                open: FuseOpenOut {
                    fh,
                    open_flags: FOPEN_KEEP_CACHE,
                    backing_id: 0,
                },
            })
        })
    }

    fn open(
        &self,
        ctx: RequestContext,
        _req: FuseOpenIn,
    ) -> BoxFuture<'_, Result<FuseOpenOut, i32>> {
        Box::pin(async move {
            let mut st = self.state.lock().unwrap();
            if !st.nodes.contains_key(&ctx.nodeid) {
                return Err(libc::ENOENT);
            }
            let fh = st.next_fh;
            st.next_fh += 1;
            Ok(FuseOpenOut {
                fh,
                open_flags: FOPEN_KEEP_CACHE,
                backing_id: 0,
            })
        })
    }

    fn read(
        &self,
        ctx: RequestContext,
        req: FuseReadIn,
    ) -> BoxFuture<'_, Result<ReadReply, i32>> {
        Box::pin(async move {
            if ctx.nodeid == SPLICE_FILE_INO {
                let file = File::open(&self.splice_backing_path).map_err(|_| libc::EIO)?;
                let fd: OwnedFd = file.into();
                return Ok(ReadReply::SpliceFd {
                    fd,
                    offset: req.offset,
                    len: req.size as usize,
                });
            }
            let st = self.state.lock().unwrap();
            let node = st.nodes.get(&ctx.nodeid).ok_or(libc::ENOENT)?;
            let off = req.offset as usize;
            if off >= node.data.len() {
                return Ok(ReadReply::Bytes(Vec::new()));
            }
            let end = (off + req.size as usize).min(node.data.len());
            Ok(ReadReply::Bytes(node.data[off..end].to_vec()))
        })
    }

    fn write(
        &self,
        ctx: RequestContext,
        req: FuseWriteIn,
        data: Bytes,
    ) -> BoxFuture<'_, Result<u32, i32>> {
        Box::pin(async move {
            let mut st = self.state.lock().unwrap();
            let node = st.nodes.get_mut(&ctx.nodeid).ok_or(libc::ENOENT)?;
            let off = req.offset as usize;
            let end = off + data.len();
            if end > node.data.len() {
                node.data.resize(end, 0);
            }
            node.data[off..end].copy_from_slice(&data);
            Ok(data.len() as u32)
        })
    }

    fn mkdir(
        &self,
        ctx: RequestContext,
        req: FuseMkdirIn,
        name: Vec<u8>,
    ) -> BoxFuture<'_, Result<FuseEntryOut, i32>> {
        Box::pin(async move {
            let name_str = String::from_utf8(name).map_err(|_| libc::EINVAL)?;
            let mut st = self.state.lock().unwrap();
            let ino = st.next_ino;
            st.next_ino += 1;
            let node = MemNode {
                ino,
                mode: libc::S_IFDIR | (req.mode & 0o7777),
                nlink: 2,
                uid: ctx.uid,
                gid: ctx.gid,
                data: Vec::new(),
                symlink_target: None,
                children: HashMap::new(),
                xattrs: HashMap::new(),
                mtime_sec: 1,
                mtime_nsec: 0,
            };
            let entry = self.make_entry(&node);
            st.nodes.insert(ino, node);
            let dir = st.nodes.get_mut(&ctx.nodeid).ok_or(libc::ENOENT)?;
            dir.children.insert(name_str, ino);
            dir.nlink += 1;
            Ok(entry)
        })
    }

    fn unlink(&self, ctx: RequestContext, name: Vec<u8>) -> BoxFuture<'_, Result<(), i32>> {
        Box::pin(async move {
            let name_str = String::from_utf8(name).map_err(|_| libc::EINVAL)?;
            let mut st = self.state.lock().unwrap();
            let dir = st.nodes.get_mut(&ctx.nodeid).ok_or(libc::ENOENT)?;
            let child_ino = dir.children.remove(&name_str).ok_or(libc::ENOENT)?;
            if let Some(child) = st.nodes.get_mut(&child_ino) {
                child.nlink = child.nlink.saturating_sub(1);
            }
            Ok(())
        })
    }

    fn rmdir(&self, ctx: RequestContext, name: Vec<u8>) -> BoxFuture<'_, Result<(), i32>> {
        Box::pin(async move {
            let name_str = String::from_utf8(name).map_err(|_| libc::EINVAL)?;
            let mut st = self.state.lock().unwrap();
            let dir = st.nodes.get_mut(&ctx.nodeid).ok_or(libc::ENOENT)?;
            let child_ino = dir.children.remove(&name_str).ok_or(libc::ENOENT)?;
            st.nodes.remove(&child_ino);
            Ok(())
        })
    }

    fn symlink(
        &self,
        ctx: RequestContext,
        name: Vec<u8>,
        target: Vec<u8>,
    ) -> BoxFuture<'_, Result<FuseEntryOut, i32>> {
        Box::pin(async move {
            let name_str = String::from_utf8(name).map_err(|_| libc::EINVAL)?;
            let mut st = self.state.lock().unwrap();
            let ino = st.next_ino;
            st.next_ino += 1;
            let node = MemNode {
                ino,
                mode: libc::S_IFLNK | 0o777,
                nlink: 1,
                uid: ctx.uid,
                gid: ctx.gid,
                data: target.clone(),
                symlink_target: Some(target),
                children: HashMap::new(),
                xattrs: HashMap::new(),
                mtime_sec: 1,
                mtime_nsec: 0,
            };
            let entry = self.make_entry(&node);
            st.nodes.insert(ino, node);
            let dir = st.nodes.get_mut(&ctx.nodeid).ok_or(libc::ENOENT)?;
            dir.children.insert(name_str, ino);
            Ok(entry)
        })
    }

    fn readlink(&self, ctx: RequestContext) -> BoxFuture<'_, Result<Vec<u8>, i32>> {
        Box::pin(async move {
            let st = self.state.lock().unwrap();
            let node = st.nodes.get(&ctx.nodeid).ok_or(libc::ENOENT)?;
            node.symlink_target.clone().ok_or(libc::EINVAL)
        })
    }

    fn link(
        &self,
        ctx: RequestContext,
        oldnodeid: u64,
        newname: Vec<u8>,
    ) -> BoxFuture<'_, Result<FuseEntryOut, i32>> {
        Box::pin(async move {
            let name_str = String::from_utf8(newname).map_err(|_| libc::EINVAL)?;
            let mut st = self.state.lock().unwrap();
            let entry = {
                let target = st.nodes.get_mut(&oldnodeid).ok_or(libc::ENOENT)?;
                target.nlink += 1;
                self.make_entry(target)
            };
            let dir = st.nodes.get_mut(&ctx.nodeid).ok_or(libc::ENOENT)?;
            dir.children.insert(name_str, oldnodeid);
            Ok(entry)
        })
    }

    fn rename(
        &self,
        ctx: RequestContext,
        newdir: u64,
        _flags: u32,
        oldname: Vec<u8>,
        newname: Vec<u8>,
    ) -> BoxFuture<'_, Result<(), i32>> {
        Box::pin(async move {
            let old_s = String::from_utf8(oldname).map_err(|_| libc::EINVAL)?;
            let new_s = String::from_utf8(newname).map_err(|_| libc::EINVAL)?;
            let mut st = self.state.lock().unwrap();
            let ino = {
                let src = st.nodes.get_mut(&ctx.nodeid).ok_or(libc::ENOENT)?;
                src.children.remove(&old_s).ok_or(libc::ENOENT)?
            };
            let dst = st.nodes.get_mut(&newdir).ok_or(libc::ENOENT)?;
            dst.children.insert(new_s, ino);
            Ok(())
        })
    }

    fn readdir(
        &self,
        ctx: RequestContext,
        req: FuseReadIn,
    ) -> BoxFuture<'_, Result<Vec<u8>, i32>> {
        Box::pin(async move {
            let st = self.state.lock().unwrap();
            let dir = st.nodes.get(&ctx.nodeid).ok_or(libc::ENOENT)?;
            let mut items: Vec<(u64, u32, String)> = vec![
                (dir.ino, libc::DT_DIR as u32, ".".to_string()),
                (FUSE_ROOT_ID, libc::DT_DIR as u32, "..".to_string()),
            ];
            let mut names: Vec<(&String, &u64)> = dir.children.iter().collect();
            names.sort_by(|a, b| a.0.cmp(b.0));
            for (name, &cino) in names {
                if let Some(child) = st.nodes.get(&cino) {
                    items.push((cino, mode_to_dtype(child.mode), name.clone()));
                }
            }
            let mut db = DirentBuf::new(req.size as usize);
            for (idx, (ino, dtype, name)) in items.into_iter().enumerate().skip(req.offset as usize)
            {
                if !db.push_dirent(ino, (idx + 1) as u64, dtype, name.as_bytes()) {
                    break;
                }
            }
            Ok(db.into_bytes())
        })
    }

    fn readdirplus(
        &self,
        ctx: RequestContext,
        req: FuseReadIn,
    ) -> BoxFuture<'_, Result<Vec<u8>, i32>> {
        Box::pin(async move {
            let st = self.state.lock().unwrap();
            let dir = st.nodes.get(&ctx.nodeid).ok_or(libc::ENOENT)?;
            let mut items: Vec<(FuseEntryOut, u64, u32, String)> = vec![
                (
                    FuseEntryOut::default(),
                    dir.ino,
                    libc::DT_DIR as u32,
                    ".".to_string(),
                ),
                (
                    FuseEntryOut::default(),
                    FUSE_ROOT_ID,
                    libc::DT_DIR as u32,
                    "..".to_string(),
                ),
            ];
            let mut names: Vec<(&String, &u64)> = dir.children.iter().collect();
            names.sort_by(|a, b| a.0.cmp(b.0));
            for (name, &cino) in names {
                if let Some(child) = st.nodes.get(&cino) {
                    items.push((
                        self.make_entry(child),
                        cino,
                        mode_to_dtype(child.mode),
                        name.clone(),
                    ));
                }
            }
            let mut db = DirentBuf::new(req.size as usize);
            for (idx, (entry, ino, dtype, name)) in
                items.into_iter().enumerate().skip(req.offset as usize)
            {
                if !db.push_dirent_plus(entry, ino, (idx + 1) as u64, dtype, name.as_bytes()) {
                    break;
                }
            }
            Ok(db.into_bytes())
        })
    }

    fn setxattr(
        &self,
        ctx: RequestContext,
        _req: FuseSetxattrIn,
        name: Vec<u8>,
        value: Vec<u8>,
    ) -> BoxFuture<'_, Result<(), i32>> {
        Box::pin(async move {
            let key = String::from_utf8(name).map_err(|_| libc::EINVAL)?;
            let mut st = self.state.lock().unwrap();
            let node = st.nodes.get_mut(&ctx.nodeid).ok_or(libc::ENOENT)?;
            node.xattrs.insert(key, value);
            Ok(())
        })
    }

    fn getxattr(
        &self,
        ctx: RequestContext,
        name: Vec<u8>,
        size: u32,
    ) -> BoxFuture<'_, Result<XattrReply, i32>> {
        Box::pin(async move {
            let key = String::from_utf8(name).map_err(|_| libc::EINVAL)?;
            let st = self.state.lock().unwrap();
            let node = st.nodes.get(&ctx.nodeid).ok_or(libc::ENOENT)?;
            let val = node.xattrs.get(&key).ok_or(libc::ENODATA)?;
            if size == 0 {
                Ok(XattrReply::Size(val.len() as u32))
            } else if (size as usize) < val.len() {
                Err(libc::ERANGE)
            } else {
                Ok(XattrReply::Data(val.clone()))
            }
        })
    }

    fn copy_file_range(
        &self,
        ctx: RequestContext,
        req: FuseCopyFileRangeIn,
    ) -> BoxFuture<'_, Result<u64, i32>> {
        Box::pin(async move {
            let mut st = self.state.lock().unwrap();
            let src_slice = {
                let src = st.nodes.get(&ctx.nodeid).ok_or(libc::ENOENT)?;
                let start = req.off_in as usize;
                if start >= src.data.len() {
                    Vec::new()
                } else {
                    let end = (start + req.len as usize).min(src.data.len());
                    src.data[start..end].to_vec()
                }
            };
            let dst = st.nodes.get_mut(&req.nodeid_out).ok_or(libc::ENOENT)?;
            let dst_off = req.off_out as usize;
            let end = dst_off + src_slice.len();
            if end > dst.data.len() {
                dst.data.resize(end, 0);
            }
            dst.data[dst_off..end].copy_from_slice(&src_slice);
            Ok(src_slice.len() as u64)
        })
    }

    fn statfs(&self, _ctx: RequestContext) -> BoxFuture<'_, Result<FuseKstatfs, i32>> {
        Box::pin(async move {
            Ok(FuseKstatfs {
                blocks: 1_000_000,
                bfree: 900_000,
                bavail: 900_000,
                files: 1_000_000,
                ffree: 999_000,
                bsize: 4096,
                namelen: 255,
                frsize: 4096,
                padding: 0,
                spare: [0; 6],
            })
        })
    }

    fn syncfs(&self, _ctx: RequestContext) -> BoxFuture<'_, Result<(), i32>> {
        Box::pin(async move {
            self.syncfs_calls.fetch_add(1, Ordering::Relaxed);
            Ok(())
        })
    }

    fn flush(&self, _ctx: RequestContext, _req: FuseFlushIn) -> BoxFuture<'_, Result<(), i32>> {
        Box::pin(async { Ok(()) })
    }

    fn fsync(&self, _ctx: RequestContext, _req: FuseFsyncIn) -> BoxFuture<'_, Result<(), i32>> {
        Box::pin(async { Ok(()) })
    }

    fn release(&self, _ctx: RequestContext, _req: FuseReleaseIn) -> BoxFuture<'_, Result<(), i32>> {
        Box::pin(async { Ok(()) })
    }

    fn access(&self, _ctx: RequestContext, _req: FuseAccessIn) -> BoxFuture<'_, Result<(), i32>> {
        Box::pin(async { Ok(()) })
    }

    fn fallocate(
        &self,
        ctx: RequestContext,
        req: FuseFallocateIn,
    ) -> BoxFuture<'_, Result<(), i32>> {
        Box::pin(async move {
            let mut st = self.state.lock().unwrap();
            let node = st.nodes.get_mut(&ctx.nodeid).ok_or(libc::ENOENT)?;
            let end = (req.offset + req.length) as usize;
            if end > node.data.len() {
                node.data.resize(end, 0);
            }
            Ok(())
        })
    }

    fn lseek(&self, ctx: RequestContext, req: FuseLseekIn) -> BoxFuture<'_, Result<u64, i32>> {
        Box::pin(async move {
            let st = self.state.lock().unwrap();
            let node = st.nodes.get(&ctx.nodeid).ok_or(libc::ENOENT)?;
            let len = node.data.len() as u64;
            if req.offset >= len {
                return Err(libc::ENXIO);
            }
            match req.whence as i32 {
                libc::SEEK_DATA => Ok(req.offset),
                libc::SEEK_HOLE => Ok(len),
                _ => Err(libc::EINVAL),
            }
        })
    }
}

fn make_temp_dir(prefix: &str) -> PathBuf {
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("{}-{}-{}", prefix, pid, nanos));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn cpath(p: &Path) -> CString {
    CString::new(p.as_os_str().as_bytes()).expect("cpath")
}

#[test]
fn live_linux6_loopback_mount_negotiates_abi_and_runs_all_ops() {
    if !Path::new("/dev/fuse").exists() {
        eprintln!("skipping live mount test: /dev/fuse not present");
        return;
    }

    let workdir = make_temp_dir("dtfs-fuse-v2-live");
    let mp = workdir.join("mnt");
    fs::create_dir_all(&mp).expect("create mountpoint");

    // Prepare a real 256 KiB backing file on disk to test zero-copy splice(2) into /dev/fuse.
    let splice_file_path = workdir.join("splice_backing.bin");
    let splice_expected: Vec<u8> = (0..(256 * 1024))
        .map(|i| ((i * 31 + 17) & 0xFF) as u8)
        .collect();
    fs::write(&splice_file_path, &splice_expected).expect("write splice backing file");

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("build tokio runtime");
    let rt_handle = rt.handle().clone();

    let mut mount_cfg = MountConfig::new(&mp);
    mount_cfg.allow_other = false;
    let mount = Arc::new(FuseMount::mount(&mount_cfg).expect("mount fuse.dtfs"));

    let (init_tx, init_rx) = oneshot::channel();
    let handler = Arc::new(MockMemFs::new(
        splice_file_path.clone(),
        splice_expected.len() as u64,
        init_tx,
    ));
    let metrics = Arc::new(FuseV2Metrics::new());
    let mut sess_cfg = FuseSessionConfig::default();
    sess_cfg.num_workers = 4;
    sess_cfg.init.writeback_cache = true;
    sess_cfg.init.splice = true;
    sess_cfg.init.readdirplus = true;
    sess_cfg.init.max_pages = 256;

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let session = FuseSession::new(sess_cfg, metrics.clone());

    struct TestMountGuard {
        shutdown_tx: watch::Sender<bool>,
        mount: Arc<FuseMount>,
        thread: Option<std::thread::JoinHandle<std::io::Result<NegotiatedCaps>>>,
        workdir: PathBuf,
    }
    impl TestMountGuard {
        fn shutdown_clean(mut self) -> std::io::Result<NegotiatedCaps> {
            let _ = self.shutdown_tx.send(true);
            let res = self
                .thread
                .take()
                .expect("session thread")
                .join()
                .expect("join session thread");
            let _ = self.mount.unmount(true);
            res
        }
    }
    impl Drop for TestMountGuard {
        fn drop(&mut self) {
            let _ = self.shutdown_tx.send(true);
            let _ = self.mount.unmount(true);
            if let Some(th) = self.thread.take() {
                let _ = th.join();
            }
            let _ = fs::remove_dir_all(&self.workdir);
        }
    }

    let mount_for_thread = mount.clone();
    let handler_for_thread = handler.clone();
    let session_thread = std::thread::Builder::new()
        .name("dtfs-v2-live-test".to_string())
        .spawn(move || {
            session.run(mount_for_thread, handler_for_thread, rt_handle, shutdown_rx)
        })
        .expect("spawn session thread");

    let guard = TestMountGuard {
        shutdown_tx,
        mount: mount.clone(),
        thread: Some(session_thread),
        workdir: workdir.clone(),
    };

    // Wait for FUSE_INIT negotiation (guaranteed within 5s).
    let (caps, notifier) = rt
        .block_on(async { tokio::time::timeout(Duration::from_secs(5), init_rx).await })
        .expect("FUSE_INIT timed out")
        .expect("FUSE_INIT channel closed");

    eprintln!("[live-v2] negotiated: {}", caps.summary_string());

    // 1. Verify findmnt FSTYPE == fuse.dtfs
    let findmnt = Command::new("findmnt")
        .args(["-T"])
        .arg(&mp)
        .args(["-n", "-o", "FSTYPE"])
        .output()
        .expect("run findmnt");
    assert!(
        findmnt.status.success(),
        "findmnt failed: {}",
        String::from_utf8_lossy(&findmnt.stderr)
    );
    let fstype = String::from_utf8_lossy(&findmnt.stdout).trim().to_string();
    assert_eq!(fstype, "fuse.dtfs", "FSTYPE must be exact fuse.dtfs");

    // 2. Verify Linux 6.x negotiated ABI capabilities
    assert_eq!(caps.kernel_major, 7);
    assert!(
        caps.kernel_minor >= 36,
        "expected Linux 6.0+ ABI >= 7.36, got 7.{}",
        caps.kernel_minor
    );
    assert!(caps.init_ext, "FUSE_INIT_EXT must negotiate on Linux 6.x");
    assert!(caps.writeback_cache, "FUSE_WRITEBACK_CACHE must negotiate");
    assert_eq!(caps.max_pages, 256, "FUSE_MAX_PAGES must negotiate 256 (1 MiB)");
    assert_eq!(caps.max_write, 1_048_576);
    assert!(caps.splice_read && caps.splice_write && caps.splice_move);
    assert!(caps.do_readdirplus && caps.readdirplus_auto);
    assert!(caps.parallel_dirops);
    assert!(caps.cache_symlinks);
    assert!(caps.supports_syncfs);
    if caps.kernel_minor >= 37 {
        assert!(caps.supports_tmpfile);
    }
    if caps.kernel_minor >= 38 {
        assert!(caps.has_expire_only);
    }
    if caps.kernel_minor >= 39 {
        assert!(caps.direct_io_allow_mmap);
        assert!(caps.supports_statx);
    }

    // 3. Create + write 256 KiB + fsync + read back
    let fpath = mp.join("hello.bin");
    let write_payload: Vec<u8> = (0..(256 * 1024)).map(|i| ((i * 7 + 3) & 0xFF) as u8).collect();
    {
        let mut f = File::create(&fpath).expect("create hello.bin");
        f.write_all(&write_payload).expect("write 256 KiB");
        f.sync_all().expect("fsync hello.bin");
    }
    let read_back = fs::read(&fpath).expect("read hello.bin");
    assert_eq!(read_back, write_payload);

    // Verify FUSE_DEV_IOC_CLONE queues were established (4 workers)
    assert_eq!(
        metrics.fuse_cloned_queues.load(Ordering::Relaxed),
        4,
        "expected 4 cloned /dev/fuse queues"
    );

    // 4. Zero-copy splice(2) read from backing file via ReadReply::SpliceFd
    let spliced = fs::read(mp.join(SPLICE_FILE_NAME)).expect("read splice_source.bin");
    assert_eq!(spliced, splice_expected, "splice read content mismatch");
    assert!(
        metrics.splice_write_bytes.load(Ordering::Relaxed) >= splice_expected.len() as u64,
        "expected zero-copy splice_write_bytes >= {}, got {}",
        splice_expected.len(),
        metrics.splice_write_bytes.load(Ordering::Relaxed)
    );

    // 5. Native statx(2) syscall (Linux 6.8+ FUSE_STATX)
    if caps.supports_statx {
        let mut stx: libc::statx = unsafe { std::mem::zeroed() };
        let c_fpath = cpath(&fpath);
        let rc = unsafe {
            libc::statx(
                libc::AT_FDCWD,
                c_fpath.as_ptr(),
                libc::AT_STATX_FORCE_SYNC,
                libc::STATX_BASIC_STATS,
                &mut stx,
            )
        };
        assert_eq!(rc, 0, "statx syscall failed: {}", std::io::Error::last_os_error());
        assert_eq!(stx.stx_size, write_payload.len() as u64);
        assert!(
            metrics.op_count(FUSE_STATX) > 0,
            "expected FUSE_STATX opcode to be served"
        );
    }

    // 6. ReaddirPlus enumeration
    let mut entries: Vec<String> = fs::read_dir(&mp)
        .expect("read_dir")
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    entries.sort();
    assert_eq!(entries, vec!["hello.bin", SPLICE_FILE_NAME]);
    assert!(
        metrics.op_count(FUSE_READDIRPLUS) > 0,
        "expected FUSE_READDIRPLUS to be used"
    );

    // 7. O_TMPFILE (Linux 6.1+ FUSE_TMPFILE) + write + read back
    if caps.supports_tmpfile {
        let c_mp = cpath(&mp);
        let tmp_fd = unsafe {
            libc::open(
                c_mp.as_ptr(),
                libc::O_TMPFILE | libc::O_RDWR,
                0o600 as libc::c_uint,
            )
        };
        assert!(
            tmp_fd >= 0,
            "open(O_TMPFILE) failed: {}",
            std::io::Error::last_os_error()
        );
        let msg = b"dtfs-tmpfile-data";
        let nw = unsafe { libc::pwrite(tmp_fd, msg.as_ptr().cast(), msg.len(), 0) };
        assert_eq!(nw as usize, msg.len());
        let mut buf = vec![0u8; msg.len()];
        let nr = unsafe { libc::pread(tmp_fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
        assert_eq!(nr as usize, msg.len());
        assert_eq!(&buf, msg);
        unsafe { libc::close(tmp_fd) };
        assert!(
            metrics.op_count(FUSE_TMPFILE) > 0,
            "expected FUSE_TMPFILE opcode to be served"
        );
    }

    // 8. copy_file_range(2)
    let copy_dst = mp.join("copied.bin");
    {
        let src_f = File::open(&fpath).expect("open src");
        let dst_f = File::create(&copy_dst).expect("create dst");
        let mut off_in: libc::loff_t = 0;
        let mut off_out: libc::loff_t = 0;
        let n = unsafe {
            libc::copy_file_range(
                src_f.as_raw_fd(),
                &mut off_in,
                dst_f.as_raw_fd(),
                &mut off_out,
                4096,
                0,
            )
        };
        assert_eq!(n, 4096, "copy_file_range failed");
    }
    assert_eq!(&fs::read(&copy_dst).expect("read copied")[..], &write_payload[..4096]);
    assert!(metrics.op_count(FUSE_COPY_FILE_RANGE) > 0);

    // 9. Symlink, rename, mkdir/rmdir, unlink, setxattr/getxattr, fallocate, lseek
    let sym = mp.join("link_to_hello");
    std::os::unix::fs::symlink("hello.bin", &sym).expect("symlink");
    assert_eq!(fs::read_link(&sym).expect("readlink"), PathBuf::from("hello.bin"));
    fs::rename(&copy_dst, mp.join("renamed.bin")).expect("rename");
    fs::create_dir(mp.join("sub")).expect("mkdir");
    fs::remove_dir(mp.join("sub")).expect("rmdir");
    fs::remove_file(mp.join("renamed.bin")).expect("unlink");
    fs::remove_file(&sym).expect("unlink symlink");

    // Xattr round-trip (FUSE_SETXATTR + FUSE_GETXATTR)
    let c_fpath = cpath(&fpath);
    let xname = CString::new("user.dtfs_test").expect("cstr");
    let xval = b"v2-native-linux6";
    assert_eq!(
        unsafe {
            libc::setxattr(
                c_fpath.as_ptr(),
                xname.as_ptr(),
                xval.as_ptr().cast(),
                xval.len(),
                0,
            )
        },
        0,
        "setxattr failed: {}",
        std::io::Error::last_os_error()
    );
    let mut xbuf = vec![0u8; 64];
    let xlen = unsafe {
        libc::getxattr(
            c_fpath.as_ptr(),
            xname.as_ptr(),
            xbuf.as_mut_ptr().cast(),
            xbuf.len(),
        )
    };
    assert_eq!(xlen as usize, xval.len());
    assert_eq!(&xbuf[..xlen as usize], xval);

    // fallocate + lseek(SEEK_DATA / SEEK_HOLE)
    {
        let rw = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&fpath)
            .expect("open rw");
        assert_eq!(
            unsafe { libc::fallocate(rw.as_raw_fd(), 0, 0, (256 * 1024 + 4096) as libc::off_t) },
            0
        );
        let data_off = unsafe { libc::lseek(rw.as_raw_fd(), 0, libc::SEEK_DATA) };
        assert_eq!(data_off, 0);
        let hole_off = unsafe { libc::lseek(rw.as_raw_fd(), 0, libc::SEEK_HOLE) };
        assert_eq!(hole_off, (256 * 1024 + 4096) as libc::off_t);
    }

    // 10. syncfs(2) — flushes dirty writeback pages; note Linux only sends
    // FUSE_SYNCFS opcode when fc->sync_fs is set (virtiofs), while regular
    // /dev/fuse mounts still execute sync_inodes_sb cleanly with rc == 0.
    // Direct FUSE_SYNCFS protocol dispatch is verified in `dispatch_handles_syncfs_opcode`.
    {
        let dir_f = File::open(&mp).expect("open mount dir");
        let rc = unsafe { libc::syncfs(dir_f.as_raw_fd()) };
        assert_eq!(rc, 0, "syncfs failed");
    }

    // 11. Unsolicited kernel cache notifications (FUSE_NOTIFY_INVAL_INODE & INVAL_ENTRY + EXPIRE_ONLY)
    notifier.inval_inode(SPLICE_FILE_INO, -1, 0).expect("notify inval_inode");
    notifier
        .inval_entry(FUSE_ROOT_ID, b"hello.bin", false)
        .expect("notify inval_entry");
    assert!(metrics.notify_inval_total.load(Ordering::Relaxed) >= 2);

    // Verify Prometheus metrics rendering includes negotiated caps and op counters
    let prom = metrics.render_prometheus();
    assert!(prom.contains("dtfs_fuse_cap_writeback 1"));
    assert!(prom.contains("dtfs_fuse_cap_splice 1"));
    assert!(prom.contains("dtfs_fuse_cloned_queues 4"));
    assert!(prom.contains("dtfs_fuse_v2_op_total{op=\"readdirplus\"}"));
    assert!(prom.contains("dtfs_fuse_v2_op_total{op=\"statx\"}"));
    assert!(prom.contains("dtfs_fuse_v2_op_total{op=\"tmpfile\"}"));

    // 12. Clean unmount & shutdown
    let session_res = guard.shutdown_clean();
    assert!(session_res.is_ok(), "session returned error: {:?}", session_res);

    // Verify mountpoint is cleanly unmounted
    let after = Command::new("findmnt")
        .args(["-T"])
        .arg(&mp)
        .args(["-n", "-o", "FSTYPE"])
        .output()
        .expect("run findmnt after unmount");
    let after_fstype = String::from_utf8_lossy(&after.stdout).trim().to_string();
    assert_ne!(
        after_fstype, "fuse.dtfs",
        "mountpoint must no longer be mounted as fuse.dtfs"
    );

    let _ = fs::remove_dir_all(&workdir);
}

#[tokio::test]
async fn dispatch_handles_syncfs_opcode() {
    use super::abi::{FuseInHeader, FuseInitConfig, FuseInitIn, negotiate_init};
    use super::dev_fuse::dispatch_raw_request;

    let (tx, _rx) = oneshot::channel();
    let handler = Arc::new(MockMemFs::new(PathBuf::from("/dev/null"), 0, tx));
    let metrics = Arc::new(FuseV2Metrics::new());
    let (_, _, caps) = negotiate_init(
        &FuseInitIn {
            major: 7,
            minor: 39,
            max_readahead: 131_072,
            flags: 0,
            flags2: 0,
            unused: [0; 11],
        },
        &FuseInitConfig::default(),
    )
    .unwrap();

    let hdr = FuseInHeader {
        len: 48,
        opcode: FUSE_SYNCFS,
        unique: 99,
        nodeid: FUSE_ROOT_ID,
        uid: 0,
        gid: 0,
        pid: 1,
        total_extlen: 0,
        padding: 0,
    };
    let (err, body) = dispatch_raw_request(hdr, &[0u8; 8], &[], &caps, &handler, &metrics).await;
    assert_eq!(err, 0);
    assert!(body.is_empty());
    assert_eq!(handler.syncfs_calls.load(Ordering::Relaxed), 1);
    assert_eq!(metrics.op_count(FUSE_SYNCFS), 1);
}

#[test]
fn linux6_inval_entry_expire_only_vs_force_unhash_forget_behavior() {
    use std::os::unix::fs::MetadataExt;
    if !Path::new("/dev/fuse").exists() {
        eprintln!("skipping live mount test: /dev/fuse not present");
        return;
    }

    let workdir = make_temp_dir("dtfs-fuse-v2-inval-probe");
    let mp = workdir.join("mnt");
    fs::create_dir_all(&mp).expect("create mountpoint");

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("build tokio runtime");
    let rt_handle = rt.handle().clone();

    let mut mount_cfg = MountConfig::new(&mp);
    mount_cfg.allow_other = false;
    let mount = Arc::new(FuseMount::mount(&mount_cfg).expect("mount fuse.dtfs"));

    let (init_tx, init_rx) = oneshot::channel();
    let handler = Arc::new(MockMemFs::new(PathBuf::from("/dev/null"), 0, init_tx));
    let metrics = Arc::new(FuseV2Metrics::new());
    let mut sess_cfg = FuseSessionConfig::default();
    sess_cfg.num_workers = 2;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let session = FuseSession::new(sess_cfg, metrics.clone());

    let mount_t = mount.clone();
    let handler_t = handler.clone();
    let session_thread = std::thread::spawn(move || {
        session.run(mount_t, handler_t, rt_handle, shutdown_rx)
    });

    let (caps, notifier) = rt
        .block_on(async { tokio::time::timeout(Duration::from_secs(5), init_rx).await })
        .expect("FUSE_INIT timed out")
        .expect("FUSE_INIT closed");

    eprintln!(
        "[inval-probe] kernel=7.{} has_expire_only={}",
        caps.kernel_minor, caps.has_expire_only
    );

    // Create two regular files and close them.
    let f_expire = mp.join("expire_only.bin");
    let f_unhash = mp.join("force_unhash.bin");
    fs::write(&f_expire, b"payload-expire").expect("write expire_only");
    fs::write(&f_unhash, b"payload-unhash").expect("write force_unhash");
    let ino_expire = fs::metadata(&f_expire).unwrap().ino();
    let ino_unhash = fs::metadata(&f_unhash).unwrap().ino();

    // 1. Send FUSE_NOTIFY_INVAL_ENTRY with force_unhash = false (FUSE_EXPIRE_ONLY).
    notifier
        .inval_entry(FUSE_ROOT_ID, b"expire_only.bin", false)
        .expect("inval_entry expire_only");
    std::thread::sleep(Duration::from_millis(150));
    let forgot_expire_only = handler
        .forgotten_inodes
        .lock()
        .unwrap()
        .get(&ino_expire)
        .copied()
        .unwrap_or(0);

    // 2. Send FUSE_NOTIFY_INVAL_ENTRY with force_unhash = true (flags = 0, kernel d_invalidate).
    notifier
        .inval_entry(FUSE_ROOT_ID, b"force_unhash.bin", true)
        .expect("inval_entry force_unhash");
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    let mut forgot_force_unhash = 0;
    while std::time::Instant::now() < deadline {
        forgot_force_unhash = handler
            .forgotten_inodes
            .lock()
            .unwrap()
            .get(&ino_unhash)
            .copied()
            .unwrap_or(0);
        if forgot_force_unhash > 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }

    eprintln!(
        "[inval-probe] ino_expire={} forgot(FUSE_EXPIRE_ONLY)={} | ino_unhash={} forgot(force_unhash=true)={}",
        ino_expire, forgot_expire_only, ino_unhash, forgot_force_unhash
    );

    // 3. Also test force_unhash=true while an open FD is held: open FD AND fresh path lookup MUST succeed!
    let open_f = File::open(&f_expire).expect("open expire_only.bin");
    notifier
        .inval_entry(FUSE_ROOT_ID, b"expire_only.bin", true)
        .expect("inval_entry while open");
    let mut buf = Vec::new();
    std::io::Read::read_to_end(&mut &open_f, &mut buf).expect("read from already-open fd");
    assert_eq!(buf, b"payload-expire");
    assert_eq!(
        fs::read(&f_expire).expect("re-lookup and read after force_unhash"),
        b"payload-expire"
    );
    drop(open_f);

    // After closing, force_unhash=true on f_expire triggers FORGET too.
    notifier
        .inval_entry(FUSE_ROOT_ID, b"expire_only.bin", true)
        .expect("inval_entry after close");
    let deadline2 = std::time::Instant::now() + Duration::from_secs(2);
    let mut forgot_expire_after_unhash = 0;
    while std::time::Instant::now() < deadline2 {
        forgot_expire_after_unhash = handler
            .forgotten_inodes
            .lock()
            .unwrap()
            .get(&ino_expire)
            .copied()
            .unwrap_or(0);
        if forgot_expire_after_unhash > 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }

    eprintln!(
        "[inval-probe] ino_expire forgot after force_unhash={}",
        forgot_expire_after_unhash
    );

    // Verify re-reading force_unhash.bin after FORGET re-lookups cleanly with zero errors!
    assert_eq!(
        fs::read(&f_unhash).expect("re-read force_unhash.bin after FORGET"),
        b"payload-unhash"
    );

    assert!(
        forgot_force_unhash > 0,
        "force_unhash=true MUST cause Linux 6.8 kernel to send FUSE_FORGET for unused regular file"
    );
    assert!(
        forgot_expire_after_unhash > 0,
        "force_unhash=true after closing open fd MUST cause FUSE_FORGET"
    );
    if caps.has_expire_only {
        assert_eq!(
            forgot_expire_only, 0,
            "FUSE_EXPIRE_ONLY only expires d_time and does NOT drop dentry / send FUSE_FORGET"
        );
    }

    let _ = shutdown_tx.send(true);
    let _ = session_thread.join().expect("join session");
    let _ = mount.unmount(true);
    let _ = fs::remove_dir_all(&workdir);
}

/// Real Linux 6.x `/dev/fuse` handler backed by `MockMemFs` + real `MetaCache` so we can
/// end-to-end stress-test `MetaCache::collect_proactive_dentry_reclaims` + kernel
/// `FUSE_NOTIFY_INVAL_ENTRY(force_unhash=true)` + `FUSE_FORGET`/`FUSE_BATCH_FORGET`
/// under multi-threaded concurrent POSIX I/O!
struct MetaCachedLoopbackFs {
    inner: MockMemFs,
    meta_cache: Arc<super::meta_cache::MetaCache>,
}

impl MetaCachedLoopbackFs {
    fn new(
        inner: MockMemFs,
        meta_cache: Arc<super::meta_cache::MetaCache>,
    ) -> Self {
        Self { inner, meta_cache }
    }

    fn attr_to_file_stat(attr: &FuseAttr) -> dtfs_client::FileStat {
        let kind = match attr.mode & libc::S_IFMT {
            libc::S_IFDIR => "dir",
            libc::S_IFLNK => "symlink",
            _ => "file",
        };
        dtfs_client::FileStat {
            ino: attr.ino,
            kind: kind.to_owned(),
            size: attr.size,
            mode: attr.mode,
            uid: attr.uid,
            gid: attr.gid,
            nlink: attr.nlink,
            atime_ns: attr.atime * 1_000_000_000 + (attr.atimensec as u64),
            mtime_ns: attr.mtime * 1_000_000_000 + (attr.mtimensec as u64),
            ctime_ns: attr.ctime * 1_000_000_000 + (attr.ctimensec as u64),
            blocks: Some(attr.blocks),
            rdev: attr.rdev,
            xattr_hint: dtfs_client::XATTR_HINT_NONE,
        }
    }
}

impl FuseHandler for MetaCachedLoopbackFs {
    fn init_done(&self, caps: &NegotiatedCaps, notifier: FuseNotifier) {
        self.inner.init_done(caps, notifier);
    }

    fn forget(&self, nodeid: u64, nlookup: u64) {
        self.inner.forget(nodeid, nlookup);
        self.meta_cache.dec_lookup(nodeid, nlookup);
    }

    fn lookup(&self, ctx: RequestContext, name: Vec<u8>) -> BoxFuture<'_, Result<FuseEntryOut, i32>> {
        Box::pin(async move {
            let name_s = String::from_utf8(name.clone()).map_err(|_| libc::EINVAL)?;
            let out = self.inner.lookup(ctx, name).await?;
            self.meta_cache.upsert_inode_and_inc_lookup(
                Self::attr_to_file_stat(&out.attr),
                out.generation,
                Duration::from_secs(30),
                1,
            );
            let _ = self.meta_cache.put_child_tracking_eviction(
                ctx.nodeid,
                name_s,
                out.nodeid,
                Duration::from_secs(30),
            );
            Ok(out)
        })
    }

    fn getattr(
        &self,
        ctx: RequestContext,
        req: FuseGetattrIn,
    ) -> BoxFuture<'_, Result<FuseAttrOut, i32>> {
        self.inner.getattr(ctx, req)
    }

    fn statx(
        &self,
        ctx: RequestContext,
        req: FuseStatxIn,
    ) -> BoxFuture<'_, Result<FuseStatxOut, i32>> {
        self.inner.statx(ctx, req)
    }

    fn setattr(
        &self,
        ctx: RequestContext,
        req: FuseSetattrIn,
    ) -> BoxFuture<'_, Result<FuseAttrOut, i32>> {
        self.inner.setattr(ctx, req)
    }

    fn create(
        &self,
        ctx: RequestContext,
        req: FuseCreateIn,
        name: Vec<u8>,
    ) -> BoxFuture<'_, Result<FuseCreateOut, i32>> {
        Box::pin(async move {
            let name_s = String::from_utf8(name.clone()).map_err(|_| libc::EINVAL)?;
            let out = self.inner.create(ctx, req, name).await?;
            self.meta_cache.upsert_inode_and_inc_lookup(
                Self::attr_to_file_stat(&out.entry.attr),
                out.entry.generation,
                Duration::from_secs(30),
                1,
            );
            self.meta_cache.note_open_mode_with_fh(
                out.entry.nodeid,
                true,
                super::meta_cache::OpenIoMode::Cached,
                None,
                true,
            );
            let _ = self.meta_cache.put_child_tracking_eviction(
                ctx.nodeid,
                name_s,
                out.entry.nodeid,
                Duration::from_secs(30),
            );
            Ok(out)
        })
    }

    fn open(
        &self,
        ctx: RequestContext,
        req: FuseOpenIn,
    ) -> BoxFuture<'_, Result<FuseOpenOut, i32>> {
        Box::pin(async move {
            let out = self.inner.open(ctx, req).await?;
            let writable = (req.flags as i32 & libc::O_ACCMODE) != libc::O_RDONLY;
            self.meta_cache.note_open_mode_with_fh(
                ctx.nodeid,
                writable,
                super::meta_cache::OpenIoMode::Cached,
                None,
                true,
            );
            Ok(out)
        })
    }

    fn release(
        &self,
        ctx: RequestContext,
        req: FuseReleaseIn,
    ) -> BoxFuture<'_, Result<(), i32>> {
        Box::pin(async move {
            let writable = (req.flags as i32 & libc::O_ACCMODE) != libc::O_RDONLY;
            self.meta_cache.note_release_mode_with_fh(
                ctx.nodeid,
                writable,
                super::meta_cache::OpenIoMode::Cached,
                true,
            );
            self.inner.release(ctx, req).await
        })
    }

    fn read(
        &self,
        ctx: RequestContext,
        req: FuseReadIn,
    ) -> BoxFuture<'_, Result<ReadReply, i32>> {
        self.inner.read(ctx, req)
    }

    fn write(
        &self,
        ctx: RequestContext,
        req: FuseWriteIn,
        data: Bytes,
    ) -> BoxFuture<'_, Result<u32, i32>> {
        Box::pin(async move {
            let end = req.offset.saturating_add(data.len() as u64);
            let n = self.inner.write(ctx, req, data).await?;
            self.meta_cache.note_local_write(ctx.nodeid, end, 1);
            Ok(n)
        })
    }

    fn mkdir(
        &self,
        ctx: RequestContext,
        req: FuseMkdirIn,
        name: Vec<u8>,
    ) -> BoxFuture<'_, Result<FuseEntryOut, i32>> {
        Box::pin(async move {
            let name_s = String::from_utf8(name.clone()).map_err(|_| libc::EINVAL)?;
            let out = self.inner.mkdir(ctx, req, name).await?;
            self.meta_cache.upsert_inode_and_inc_lookup(
                Self::attr_to_file_stat(&out.attr),
                out.generation,
                Duration::from_secs(30),
                1,
            );
            let _ = self.meta_cache.put_child_tracking_eviction(
                ctx.nodeid,
                name_s,
                out.nodeid,
                Duration::from_secs(30),
            );
            Ok(out)
        })
    }

    fn unlink(&self, ctx: RequestContext, name: Vec<u8>) -> BoxFuture<'_, Result<(), i32>> {
        Box::pin(async move {
            let name_s = String::from_utf8(name.clone()).map_err(|_| libc::EINVAL)?;
            self.inner.unlink(ctx, name).await?;
            if let Some(child_ino) = self.meta_cache.lookup_child_any(ctx.nodeid, &name_s) {
                self.meta_cache.mark_unlinked(child_ino);
            }
            self.meta_cache.remove_child(ctx.nodeid, &name_s, true);
            Ok(())
        })
    }

    fn rmdir(&self, ctx: RequestContext, name: Vec<u8>) -> BoxFuture<'_, Result<(), i32>> {
        Box::pin(async move {
            let name_s = String::from_utf8(name.clone()).map_err(|_| libc::EINVAL)?;
            self.inner.rmdir(ctx, name).await?;
            self.meta_cache.remove_child(ctx.nodeid, &name_s, true);
            Ok(())
        })
    }

    fn rename(
        &self,
        ctx: RequestContext,
        newdir: u64,
        flags: u32,
        oldname: Vec<u8>,
        newname: Vec<u8>,
    ) -> BoxFuture<'_, Result<(), i32>> {
        Box::pin(async move {
            let old_s = String::from_utf8(oldname.clone()).map_err(|_| libc::EINVAL)?;
            let new_s = String::from_utf8(newname.clone()).map_err(|_| libc::EINVAL)?;
            self.inner.rename(ctx, newdir, flags, oldname, newname).await?;
            let moved_ino = self.meta_cache.lookup_child_any(ctx.nodeid, &old_s);
            self.meta_cache.remove_child(ctx.nodeid, &old_s, true);
            if let Some(ino) = moved_ino {
                let _ = self.meta_cache.put_child_tracking_eviction(
                    newdir,
                    new_s,
                    ino,
                    Duration::from_secs(30),
                );
            }
            Ok(())
        })
    }

    fn readdir(
        &self,
        ctx: RequestContext,
        req: FuseReadIn,
    ) -> BoxFuture<'_, Result<Vec<u8>, i32>> {
        self.inner.readdir(ctx, req)
    }

    fn readdirplus(
        &self,
        ctx: RequestContext,
        req: FuseReadIn,
    ) -> BoxFuture<'_, Result<Vec<u8>, i32>> {
        self.inner.readdirplus(ctx, req)
    }
}

fn deterministic_crc_payload(tag: u32) -> Vec<u8> {
    let mut buf = vec![0u8; 512];
    let mut state: u64 = 0xcbf29ce484222325 ^ (tag as u64).wrapping_mul(0x9e3779b97f4a7c15);
    buf[0..4].copy_from_slice(&tag.to_le_bytes());
    for chunk in buf[4..504].chunks_mut(8) {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        let bytes = state.to_le_bytes();
        chunk.copy_from_slice(&bytes[..chunk.len()]);
    }
    // FNV-1a 64-bit checksum trailer in last 8 bytes.
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in &buf[..504] {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    buf[504..512].copy_from_slice(&hash.to_le_bytes());
    buf
}

fn verify_crc_payload(tag: u32, data: &[u8]) -> Result<(), String> {
    if data.len() != 512 {
        return Err(format!("short/wrong read len={} for tag={tag}", data.len()));
    }
    let got_tag = u32::from_le_bytes(data[0..4].try_into().unwrap());
    if got_tag != tag {
        return Err(format!("tag mismatch: expected {tag}, got {got_tag}"));
    }
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in &data[..504] {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    let stored = u64::from_le_bytes(data[504..512].try_into().unwrap());
    if hash != stored {
        return Err(format!("CRC mismatch for tag={tag}: expected {stored:#x}, got {hash:#x}"));
    }
    Ok(())
}

#[test]
fn live_linux6_proactive_dentry_reclaim_caps_pinned_inodes_with_zero_concurrent_io_errors() {
    use super::abi::{FUSE_BATCH_FORGET, FUSE_FORGET};
    use super::meta_cache::{MetaCache, MetaCacheConfig};
    use std::io::Read;
    use std::sync::atomic::AtomicBool;

    if !Path::new("/dev/fuse").exists() {
        eprintln!("skipping live mount test: /dev/fuse not present");
        return;
    }

    let workdir = make_temp_dir("dtfs-fuse-v2-proactive-reclaim");
    let mp = workdir.join("mnt");
    fs::create_dir_all(&mp).expect("create mountpoint");

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("build tokio runtime");
    let rt_handle = rt.handle().clone();

    let mut mount_cfg = MountConfig::new(&mp);
    mount_cfg.allow_other = false;
    let mount = Arc::new(FuseMount::mount(&mount_cfg).expect("mount fuse.dtfs"));

    let (init_tx, init_rx) = oneshot::channel();
    let meta_cache = Arc::new(MetaCache::new(MetaCacheConfig {
        max_inodes: 4_096,
        max_dir_entries: 4_096,
        ..Default::default()
    }));
    let handler = Arc::new(MetaCachedLoopbackFs::new(
        MockMemFs::new(PathBuf::from("/dev/null"), 0, init_tx),
        Arc::clone(&meta_cache),
    ));
    let metrics = Arc::new(FuseV2Metrics::new());
    let mut sess_cfg = FuseSessionConfig::default();
    sess_cfg.num_workers = 4;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let session = FuseSession::new(sess_cfg, metrics.clone());

    let mount_t = mount.clone();
    let handler_t = handler.clone();
    let session_thread = std::thread::spawn(move || {
        session.run(mount_t, handler_t, rt_handle, shutdown_rx)
    });

    let (_caps, notifier) = rt
        .block_on(async { tokio::time::timeout(Duration::from_secs(5), init_rx).await })
        .expect("FUSE_INIT timed out")
        .expect("FUSE_INIT closed");

    // --- Phase A: Create 1,500 small files across 4 subdirectories -> verify proactive reclaim
    //     triggers real Linux 6.x FUSE_FORGET and pulls pinned_inodes back down to ~256! ---
    let subdirs: Vec<PathBuf> = (0..4).map(|i| mp.join(format!("d_{i}"))).collect();
    for d in &subdirs {
        fs::create_dir(d).expect("mkdir subdir");
    }

    let total_files = 1_500u32;
    for i in 0..total_files {
        let dir = &subdirs[(i % 4) as usize];
        let p = dir.join(format!("f_{i:04}.bin"));
        fs::write(&p, deterministic_crc_payload(i)).expect("write initial small file");
    }

    let pinned_before = meta_cache.pinned_inode_count();
    assert!(
        pinned_before >= total_files as usize,
        "expected >= {total_files} pinned inodes before reclaim, got {pinned_before}"
    );

    // Wait past min_age=20ms, then invoke proactive reclaim rounds targeting soft_cap=256.
    std::thread::sleep(Duration::from_millis(40));
    let soft_cap = 256usize;
    let min_age = Duration::from_millis(20);
    for _round in 0..8 {
        let cands = meta_cache.collect_proactive_dentry_reclaims(
            FUSE_ROOT_ID,
            soft_cap,
            min_age,
            2_048,
            |_| false,
        );
        if cands.is_empty() {
            break;
        }
        for c in cands {
            if notifier
                .inval_entry(c.parent_ino, c.name.as_bytes(), true)
                .is_ok()
            {
                metrics
                    .proactive_dentry_expires
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    // Wait for Linux kernel to deliver FUSE_FORGET / FUSE_BATCH_FORGET.
    let forget_deadline = std::time::Instant::now() + Duration::from_secs(3);
    while meta_cache.pinned_inode_count() > soft_cap + 64
        && std::time::Instant::now() < forget_deadline
    {
        std::thread::sleep(Duration::from_millis(20));
    }
    let pinned_after = meta_cache.pinned_inode_count();
    let expired_phase_a = metrics.proactive_dentry_expires.load(Ordering::Relaxed);
    let forgets_phase_a =
        metrics.op_count(FUSE_FORGET) + metrics.op_count(FUSE_BATCH_FORGET);
    eprintln!(
        "[proactive-reclaim] phase A: pinned {} -> {} (cap={}), expires={}, forget_ops={}",
        pinned_before, pinned_after, soft_cap, expired_phase_a, forgets_phase_a
    );
    assert!(
        pinned_after <= soft_cap + 64,
        "proactive reclaim failed to pull pinned_inodes back toward cap={soft_cap}: before={pinned_before}, after={pinned_after}"
    );
    assert!(
        expired_phase_a >= 1_100,
        "expected >= 1100 proactive dentry expires, got {expired_phase_a}"
    );
    assert!(
        forgets_phase_a > 0,
        "Linux kernel must emit FUSE_FORGET / FUSE_BATCH_FORGET after proactive reclaim"
    );

    // --- Phase B: Multi-threaded concurrent POSIX stress (open, read+CRC, stat, rename,
    //     create+unlink, long-lived open FD) WHILE proactive dentry reclaim fires continuously! ---
    let stop = Arc::new(AtomicBool::new(false));
    let errors: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

    let stop_r = Arc::clone(&stop);
    let mc_r = Arc::clone(&meta_cache);
    let notif_r = notifier.clone();
    let metrics_r = Arc::clone(&metrics);
    let reclaimer = std::thread::spawn(move || {
        while !stop_r.load(Ordering::Relaxed) {
            let cands = mc_r.collect_proactive_dentry_reclaims(
                FUSE_ROOT_ID,
                64,
                Duration::from_millis(5),
                512,
                |_| false,
            );
            for c in cands {
                if notif_r
                    .inval_entry(c.parent_ino, c.name.as_bytes(), true)
                    .is_ok()
                {
                    metrics_r
                        .proactive_dentry_expires
                        .fetch_add(1, Ordering::Relaxed);
                }
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    });

    let mut workers = Vec::new();

    // 3 concurrent open + stat + read + CRC-verify threads targeting d_0 and d_1 files!
    for tid in 0..3u32 {
        let mp_w = mp.clone();
        let errs = Arc::clone(&errors);
        workers.push(std::thread::spawn(move || {
            for iter in 0..400u32 {
                // Pick files in d_0 (i%4==0) and d_1 (i%4==1) that are never renamed/unlinked.
                let idx = ((iter.wrapping_mul(37).wrapping_add(tid * 131)) % 750) * 2;
                let dir_idx = idx % 4;
                let file_idx = if dir_idx < 2 { idx } else { idx - 2 };
                let p = mp_w
                    .join(format!("d_{}", file_idx % 4))
                    .join(format!("f_{file_idx:04}.bin"));
                match fs::metadata(&p) {
                    Ok(m) if m.len() == 512 => {}
                    Ok(m) => errs
                        .lock()
                        .unwrap()
                        .push(format!("reader {tid} bad size {} on {:?}", m.len(), p)),
                    Err(e) => errs
                        .lock()
                        .unwrap()
                        .push(format!("reader {tid} stat err on {:?}: {e}", p)),
                }
                match fs::read(&p) {
                    Ok(data) => {
                        if let Err(msg) = verify_crc_payload(file_idx, &data) {
                            errs.lock().unwrap().push(format!("reader {tid}: {msg}"));
                        }
                    }
                    Err(e) => errs
                        .lock()
                        .unwrap()
                        .push(format!("reader {tid} read err on {:?}: {e}", p)),
                }
            }
        }));
    }

    // 1 thread holding an open FD continuously while doing repeated pread + CRC verify!
    {
        let p_open = mp.join("d_0").join("f_0000.bin");
        let errs = Arc::clone(&errors);
        workers.push(std::thread::spawn(move || {
            let mut f = match File::open(&p_open) {
                Ok(f) => f,
                Err(e) => {
                    errs.lock().unwrap().push(format!("open-fd open err: {e}"));
                    return;
                }
            };
            for iter in 0..200u32 {
                let mut buf = Vec::new();
                if let Err(e) = std::io::Seek::seek(&mut f, std::io::SeekFrom::Start(0)) {
                    errs.lock().unwrap().push(format!("open-fd seek err: {e}"));
                    break;
                }
                if let Err(e) = f.read_to_end(&mut buf) {
                    errs.lock()
                        .unwrap()
                        .push(format!("open-fd read err iter={iter}: {e}"));
                    break;
                }
                if let Err(msg) = verify_crc_payload(0, &buf) {
                    errs.lock().unwrap().push(format!("open-fd crc: {msg}"));
                    break;
                }
                std::thread::sleep(Duration::from_millis(1));
            }
        }));
    }

    // 1 rename thread atomically renaming files back and forth inside d_2 and verifying CRC!
    {
        let d2 = mp.join("d_2");
        let errs = Arc::clone(&errors);
        workers.push(std::thread::spawn(move || {
            for k in 0..150u32 {
                let file_idx = k * 4 + 2; // belongs to d_2
                let orig = d2.join(format!("f_{file_idx:04}.bin"));
                let moved = d2.join(format!("f_{file_idx:04}.moved"));
                if let Err(e) = fs::rename(&orig, &moved) {
                    errs.lock()
                        .unwrap()
                        .push(format!("rename orig->moved {file_idx}: {e}"));
                    continue;
                }
                match fs::read(&moved) {
                    Ok(data) => {
                        if let Err(msg) = verify_crc_payload(file_idx, &data) {
                            errs.lock().unwrap().push(format!("rename crc1: {msg}"));
                        }
                    }
                    Err(e) => errs
                        .lock()
                        .unwrap()
                        .push(format!("rename read moved {file_idx}: {e}")),
                }
                if let Err(e) = fs::rename(&moved, &orig) {
                    errs.lock()
                        .unwrap()
                        .push(format!("rename moved->orig {file_idx}: {e}"));
                    continue;
                }
                match fs::read(&orig) {
                    Ok(data) => {
                        if let Err(msg) = verify_crc_payload(file_idx, &data) {
                            errs.lock().unwrap().push(format!("rename crc2: {msg}"));
                        }
                    }
                    Err(e) => errs
                        .lock()
                        .unwrap()
                        .push(format!("rename read orig {file_idx}: {e}")),
                }
            }
        }));
    }

    // 1 create + write + read-CRC + unlink churn thread in d_3!
    {
        let d3 = mp.join("d_3");
        let errs = Arc::clone(&errors);
        workers.push(std::thread::spawn(move || {
            for k in 0..300u32 {
                let tag = 50_000 + k;
                let p = d3.join(format!("churn_{k:04}.bin"));
                if let Err(e) = fs::write(&p, deterministic_crc_payload(tag)) {
                    errs.lock()
                        .unwrap()
                        .push(format!("churn write {k}: {e}"));
                    continue;
                }
                match fs::read(&p) {
                    Ok(data) => {
                        if let Err(msg) = verify_crc_payload(tag, &data) {
                            errs.lock().unwrap().push(format!("churn crc {k}: {msg}"));
                        }
                    }
                    Err(e) => errs.lock().unwrap().push(format!("churn read {k}: {e}")),
                }
                if let Err(e) = fs::remove_file(&p) {
                    errs.lock()
                        .unwrap()
                        .push(format!("churn unlink {k}: {e}"));
                }
            }
        }));
    }

    for w in workers {
        w.join().expect("worker thread panicked");
    }
    stop.store(true, Ordering::Relaxed);
    reclaimer.join().expect("reclaimer thread panicked");

    let recorded_errs = errors.lock().unwrap();
    assert!(
        recorded_errs.is_empty(),
        "concurrent POSIX ops under continuous proactive dentry reclaim experienced {} errors: {:?}",
        recorded_errs.len(),
        &recorded_errs[..recorded_errs.len().min(10)]
    );

    let total_expires = metrics.proactive_dentry_expires.load(Ordering::Relaxed);
    eprintln!(
        "[proactive-reclaim] phase B complete: ZERO concurrent errors, total_expires={}, final_pinned={}",
        total_expires,
        meta_cache.pinned_inode_count()
    );
    assert!(total_expires > expired_phase_a);

    let _ = shutdown_tx.send(true);
    let _ = session_thread.join().expect("join session");
    let _ = mount.unmount(true);
    let _ = fs::remove_dir_all(&workdir);
}
