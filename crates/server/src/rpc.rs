use base64::{engine::general_purpose::STANDARD, Engine};
use dtfs_core::{
    fs::{Fs, RemoveTreeProgress},
    model::{Acl, Identity, Inode, Kind, Stat},
    Error, Result,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
pub fn string<'a>(a: &'a Value, key: &str) -> Result<&'a str> {
    a.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| Error::new(libc::EINVAL, format!("missing string {key}")))
}
pub fn number(a: &Value, key: &str) -> Result<u64> {
    a.get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| Error::new(libc::EINVAL, format!("missing unsigned {key}")))
}
fn inode(fs: &Fs, a: &Value, id: &Identity, write: bool) -> Result<u64> {
    if let Some(fh) = a.get("fh").and_then(Value::as_u64).filter(|v| *v != 0) {
        let i = fs.handle_inode(fh, id, write)?;
        if a.get("ino").and_then(Value::as_u64).is_some_and(|v| v != i) {
            return Err(Error::new(libc::EBADF, "inode/handle mismatch"));
        }
        Ok(i)
    } else if let Some(i) = a.get("ino").and_then(Value::as_u64) {
        fs.inode(i)?;
        Ok(i)
    } else {
        fs.resolve(string(a, "path")?, id)
    }
}
pub fn stat(fs: &Fs, args: &Value, id: &Identity) -> Result<Stat> {
    fs.stat(inode(fs, args, id, false)?)
}

/// Read only already-stored xattr bytes from an already-resolved `Inode`
/// (hot in RAM or point-read off-lock from a cold page).
pub(crate) fn stored_xattr_from_inode(n: &Inode, name: &str, id: &Identity) -> Result<Vec<u8>> {
    if id.uid != n.stat.uid {
        n.acl.check(id, 4)?;
    }
    n.xattrs
        .get(name)
        .cloned()
        .ok_or_else(|| Error::new(libc::ENODATA, "attribute missing"))
}

/// Read only already-stored xattr bytes under `&Fs` without ever triggering
/// server-side BOS data reads (`compute_lazy_sha256_digest`). Used for
/// non-digest xattrs and for `user.sha256` when `metadata_only=true`.
pub(crate) fn stored_xattr(fs: &Fs, ino: u64, name: &str, id: &Identity) -> Result<Vec<u8>> {
    stored_xattr_from_inode(fs.inode(ino)?, name, id)
}

pub(crate) fn stored_xattr_get(fs: &Fs, args: &Value, id: &Identity) -> Result<Value> {
    let ino = inode(fs, args, id, false)?;
    let data = stored_xattr(fs, ino, string(args, "name")?, id)?;
    Ok(json!({"data": STANDARD.encode(data)}))
}

pub(crate) fn status_json(fs: &Fs, extras: Option<&StatusExtras>) -> Value {
    let mut status = json!({
        "backend": fs.chunks.backend().name(),
        "generation": fs.tree().generation,
        "durable_generation": fs.durable_generation(),
        "inodes": fs.tree().inodes.len(),
        "logical_bytes": fs.logical_used(),
        "hot_bytes": fs.chunks.hot_used(),
        "disk_bytes": fs.chunks.disk_used(),
        "metadata_authority": "single",
        "native_transport_protocol": "DTF1",
        "raw_http_io": true,
        "native_kernel_verified": false,
    });
    let fencing = fs.fencing().status();
    status["fencing"] = json!({
        "capability": fencing.capability.map(|capability| capability.as_str()),
        "publish_conflicts": fencing.conflicts,
        "publish_fenced": fencing.fenced,
        "publish_fallback_unconditional": fencing.fallback_unconditional,
        "publish_fencing_violations": fencing.violations,
    });
    if let Some(cache) = crate::read_cache::status_json() {
        status["read_cache"] = cache;
    }
    if let Some(extras) = extras {
        status["fsync_policy"] = json!(extras.fsync_policy);
        status["capabilities"] = json!(extras.capabilities);
    }
    status
}
pub fn read(fs: &Fs, args: &Value, id: &Identity) -> Result<Vec<u8>> {
    let ino = inode(fs, args, id, false)?;
    let size = usize::try_from(number(args, "size")?)
        .map_err(|_| Error::new(libc::EFBIG, "size overflow"))?;
    let opened = args
        .get("fh")
        .and_then(Value::as_u64)
        .is_some_and(|fh| fh != 0);
    fs.read(ino, number(args, "offset")?, size, id, opened)
}

pub fn prepare_read(fs: &mut Fs, args: &Value, id: &Identity) -> Result<dtfs_core::fs::ReadLease> {
    let ino = inode(fs, args, id, false)?;
    let size = usize::try_from(number(args, "size")?)
        .map_err(|_| Error::new(libc::EFBIG, "size overflow"))?;
    fs.prepare_read(
        ino,
        number(args, "offset")?,
        size,
        id,
        args.get("fh").and_then(Value::as_u64).filter(|fh| *fh != 0),
    )
}

pub fn encode_read(data: Vec<u8>) -> Value {
    Value::Object(serde_json::Map::from_iter([(
        "data".into(),
        Value::String(STANDARD.encode(data)),
    )]))
}

fn bytes(a: &Value, key: &str, max: usize) -> Result<Vec<u8>> {
    let s = string(a, key)?;
    if s.len() > max.saturating_mul(4).div_ceil(3) + 4 {
        return Err(Error::new(libc::EFBIG, "encoded data exceeds bound"));
    }
    let b = STANDARD
        .decode(s)
        .map_err(|_| Error::new(libc::EINVAL, "invalid base64"))?;
    if b.len() > max {
        return Err(Error::new(libc::EFBIG, "data exceeds bound"));
    }
    Ok(b)
}
/// System-reserved root for the `.csidata` PV layout (prd/csidata-pv-design.md).
///
/// Safety model: the root and every per-PV `/.csidata/<id8>` child are created
/// `0700 root:root` by the DTFS operator, and only operator bind-mounts of
/// those child directories are exposed to workloads. Non-root clients cannot
/// traverse the reserved root; a root client can still address the subpaths
/// directly (root identity is trusted, not defended). This guard therefore
/// limits blast radius in the shared server namespace — no RPC may remove or
/// rename the reserved root itself — while creation and rename *inside*
/// `/.csidata/...` stay available to the operator. It is not a privilege
/// boundary.
const CSIDATA_ROOT: &str = "/.csidata";

/// Capacity advertised by `statfs`/`capacity` (user ruling 2026-11-16): DTFS
/// is a distributed filesystem and must not constrain the client's capacity
/// view — `df` on a DTFS mount defaults to 1024 TiB.  Internal accounting
/// (`logical_bytes`, backend tiers) still bounds what the server stores;
/// pressure is expressed as retryable EBUSY/503, never as a client-visible
/// capacity limit.  `used` stays truthful so dashboards can reconcile.
///
/// Every transport reports this one value: the JSON/gRPC `statfs` arm and the
/// native DTF1 STATFS(19) reply (A3-8), mirroring `dtfs_srv.ko`'s
/// `statfs_bytes` module parameter (default 1 PiB).
pub(crate) const STATFS_ADVERTISED_BYTES: u64 = 1 << 50;

fn is_reserved_root(path: &str) -> bool {
    // `Fs::resolve` ignores empty and "." components and rejects "..", so a
    // component comparison catches every spelling that reaches the same inode.
    let mut parts = path.split('/').filter(|c| !c.is_empty() && *c != ".");
    parts.next() == Some(".csidata") && parts.next().is_none()
}

/// Refuse an operation that would remove or rename the reserved root. Every
/// transport (JSON RPC, DTF1 native, FUSE gRPC, S3 bucket delete) calls this
/// with the fully resolved path(s) before touching the namespace.
pub(crate) fn guard_reserved_root(op: &str, paths: &[&str]) -> Result<()> {
    for path in paths {
        if is_reserved_root(path) {
            return Err(Error::new(
                libc::EPERM,
                format!("{op} may not touch reserved root {CSIDATA_ROOT}"),
            ));
        }
    }
    Ok(())
}

fn reserved_root_guard(op: &str, a: &Value) -> Result<()> {
    match op {
        "unlink" | "rmdir" | "remove_tree" => guard_reserved_root(op, &[string(a, "path")?]),
        "rename" => guard_reserved_root(op, &[string(a, "source")?, string(a, "target")?]),
        _ => Ok(()),
    }
}

/// Maximum leaves/empty directories unlinked per `fs.lock()` acquisition in
/// [`remove_tree_chunked`]. Keeps each exclusive hold sub-5ms even for 50k+
/// file subtrees.
pub(crate) const REMOVE_TREE_CHUNK_OPS: usize = 512;

/// Remove a subtree in bounded `REMOVE_TREE_CHUNK_OPS` chunks, releasing
/// `state.fs.lock()` and yielding between chunks so large `remove_tree` calls
/// never stall concurrent gRPC / HTTP metadata RPCs.
pub(crate) fn remove_tree_chunked(
    state: &crate::State,
    a: &Value,
    id: &Identity,
) -> Result<Value> {
    reserved_root_guard("remove_tree", a)?;
    let path = string(a, "path")?;
    let (root_ino, parent_ino, name) =
        state.fs_read_faultable(|fs| fs.resolve_remove_tree(path, id))?;
    loop {
        let progress = state.fs_write_faultable(|fs| {
            fs.remove_tree_chunk(root_ino, parent_ino, &name, REMOVE_TREE_CHUNK_OPS, id)
        })?;
        match progress {
            RemoveTreeProgress::Done { .. } => return Ok(json!({})),
            RemoveTreeProgress::InProgress { .. } => {
                std::thread::yield_now();
            }
        }
    }
}

/// Typed create-open used by both the JSON transport (which parses args) and
/// the gRPC FUSE plane (which has typed fields). Keeping one implementation
/// guarantees byte-identical behavior across transports.
pub(crate) struct CreateOpen {
    pub stat: Stat,
    pub fh: u64,
    pub created: bool,
}

pub(crate) fn create_open_at(
    fs: &mut Fs,
    path: &str,
    flags: i32,
    mode: u32,
    umask: u32,
    requested_uid: u32,
    requested_gid: u32,
    id: &Identity,
) -> Result<CreateOpen> {
    let flags = flags | libc::O_CREAT;
    let mut mode = mode;
    match fs.resolve(path, id) {
        Ok(ino) => {
            if flags & libc::O_EXCL != 0 {
                return Err(Error::new(libc::EEXIST, "exclusive create collision"));
            }
            if fs.stat(ino)?.kind != Kind::File {
                return Err(Error::new(
                    libc::EISDIR,
                    "create_open requires regular file",
                ));
            }
            let fh = fs.open(ino, flags & !libc::O_TRUNC, id)?;
            return Ok(CreateOpen {
                stat: fs.stat(ino)?,
                fh,
                created: false,
            });
        }
        Err(e) if e.code == libc::ENOENT => (),
        Err(e) => return Err(e),
    }
    let parent_path = path
        .trim_end_matches('/')
        .rsplit_once('/')
        .ok_or_else(|| Error::new(libc::EINVAL, "absolute create path"))?
        .0;
    let parent = fs.resolve(
        if parent_path.is_empty() {
            "/"
        } else {
            parent_path
        },
        id,
    )?;
    let n = fs.inode(parent)?;
    let inherited_gid = (n.stat.mode & 0o2000 != 0).then_some(n.stat.gid);
    let default = n.xattrs.get(dtfs_core::acl::DEFAULT).cloned();
    if default.is_none() {
        mode &= !umask;
    }
    let (ino, fh) = fs.create_stage(path, id)?;
    let result = (|| -> Result<CreateOpen> {
        let uid = if id.uid == 0 {
            Some(requested_uid)
        } else {
            None
        };
        let gid = if id.uid == 0 {
            Some(inherited_gid.unwrap_or(requested_gid))
        } else {
            None
        };
        let stat = fs.setattr(ino, Some(mode), uid, gid, None, None, id)?;
        if let Some(default) = default {
            fs.set_acl(
                ino,
                dtfs_core::acl::inherit(&default, stat.uid, stat.gid, stat.mode)?,
                id,
            )?;
        }
        fs.restrict_creation_handle(fh, flags, id)?;
        let stat = fs.publish_stage(ino, path, id)?;
        Ok(CreateOpen {
            stat,
            fh,
            created: true,
        })
    })();
    if result.is_err() {
        let _ = fs.close(fh, id);
    }
    result
}

fn create_open(fs: &mut Fs, a: &Value, id: &Identity) -> Result<Value> {
    let path = string(a, "path")?;
    let flags = (a
        .get("flags")
        .and_then(Value::as_i64)
        .unwrap_or(libc::O_RDWR as i64) as i32)
        | libc::O_CREAT;
    let mode = a.get("mode").and_then(Value::as_u64).unwrap_or(0o644) as u32;
    let umask = a.get("umask").and_then(Value::as_u64).unwrap_or(0) as u32;
    let uid = a.get("uid").and_then(Value::as_u64).unwrap_or(0) as u32;
    let gid = a.get("gid").and_then(Value::as_u64).unwrap_or(0) as u32;
    let opened = create_open_at(fs, path, flags, mode, umask, uid, gid, id)?;
    Ok(json!({"stat":opened.stat,"fh":opened.fh,"created":opened.created}))
}

/// Operator-visible facts that live on `State`, not `Fs`: the write policy
/// (A01 S2, `surface.server_policy`) and the supported-interface list
/// (A01 S3, `surface.interface`). Only the `status` op consumes them.
pub struct StatusExtras {
    pub fsync_policy: &'static str,
    pub capabilities: &'static [&'static str],
}

/// Listing/status entry for a snapshot in the durable table. A snapshot kept
/// LOCAL_ONLY after a transport-class flush failure (A05 P1) reports
/// `state=LOCAL_ONLY, durable=false, upload_pending=true` plus the degraded
/// reason until a published generation covers its adoption; everything else
/// is READY. The local-first registry READY contract (snapshot_commit) is
/// unchanged: those snapshots are not marked here.
pub fn snapshot_entry(fs: &Fs, snapshot: &dtfs_core::model::Snapshot) -> Value {
    let mut value = json!({
        "name": snapshot.name,
        "path": snapshot.path,
        "created_ns": snapshot.created_ns,
    });
    match fs.snapshot_local_only_mark(&snapshot.name) {
        Some(mark) => {
            value["durable"] = json!(false);
            value["state"] = json!("LOCAL_ONLY");
            value["pct"] = json!(0);
            value["upload_pending"] = json!(true);
            value["degraded"] = json!(true);
            value["reason"] = json!(mark.reason);
        }
        None => {
            value["durable"] = json!(true);
            value["state"] = json!("READY");
            value["pct"] = json!(100);
        }
    }
    value
}

pub fn dispatch(fs: &mut Fs, op: &str, a: &Value, id: &Identity) -> Result<Value> {
    dispatch_with(fs, op, a, id, None)
}

pub fn dispatch_with(
    fs: &mut Fs,
    op: &str,
    a: &Value,
    id: &Identity,
    extras: Option<&StatusExtras>,
) -> Result<Value> {
    reserved_root_guard(op, a)?;
    match op {
  "stat"=>Ok(json!(stat(fs,a,id)?)),
  "list"=>{let entries=fs.list(inode(fs,a,id,false)?,id)?;Ok(Value::Array(entries.into_iter().map(|(name,stat)|json!({"name":name,"stat":stat})).collect()))},
  "create_open"=>create_open(fs,a,id),
  "create"|"mkdir"|"symlink"|"mknod"=>{
   let path=string(a,"path")?;let parent_path=path.trim_end_matches('/').rsplit_once('/').ok_or_else(||Error::new(libc::EINVAL,"absolute create path"))?.0;
   let parent=fs.resolve(if parent_path.is_empty(){"/"}else{parent_path},id)?;let p=fs.inode(parent)?;
   let inherited_gid=(p.stat.mode&0o2000!=0).then_some(p.stat.gid);let has_default=p.xattrs.contains_key(dtfs_core::acl::DEFAULT);
   let mut mode=a.get("mode").and_then(Value::as_u64).unwrap_or(if op=="mkdir"{0o755}else{0o644})as u32;
   // Linux symlinks are always 0777 (symlink(2) carries no mode; the native
   // transport hardcodes it) — the FUSE/gRPC path sends no mode, and the
   // generic 0644 default made lstat on a mounted symlink report 0644.
   if op=="symlink"{mode=0o777;}
   if !has_default&&op!="symlink"{mode&=!(a.get("umask").and_then(Value::as_u64).unwrap_or(0)as u32);}
   let kind=match op{"mkdir"=>Kind::Dir,"symlink"=>Kind::Symlink,"mknod"=>match mode&libc::S_IFMT{libc::S_IFIFO=>Kind::Fifo,libc::S_IFSOCK=>Kind::Socket,libc::S_IFCHR=>Kind::Char,libc::S_IFBLK=>Kind::Block,libc::S_IFREG|0=>Kind::File,_=>return Err(Error::new(libc::EOPNOTSUPP,"unsupported node type"))},_=>Kind::File};
   let rdev=if op=="mknod"{a.get("rdev").and_then(Value::as_u64).unwrap_or(0)}else{0};
   let rdev=u32::try_from(rdev).map_err(|_|Error::new(libc::EOVERFLOW,"device number"))?;
   let mut owner=id.clone();if id.uid==0{owner.uid=a.get("uid").and_then(Value::as_u64).unwrap_or(0)as u32;owner.gid=inherited_gid.unwrap_or(a.get("gid").and_then(Value::as_u64).unwrap_or(0)as u32);}
   // Permission checks use authenticated identity; ownership is applied after creation.
   let stat=fs.create_node(string(a,"path")?,kind,mode,rdev,id,a.get("target").and_then(Value::as_str))?;
   if owner.uid!=id.uid||owner.gid!=id.gid{Ok(json!(fs.setattr(stat.ino,None,Some(owner.uid),Some(owner.gid),None,None,id)?))}else{Ok(json!(stat))}
  },
  "open"=>Ok(json!({"fh":fs.open(inode(fs,a,id,false)?,a.get("flags").and_then(Value::as_i64).unwrap_or(0)as i32,id)?})),
  "close"=>{fs.close(number(a,"fh")?,id)?;Ok(json!({}))},
  "read"=>read(fs,a,id).map(encode_read),
  "write"=>{let ino=inode(fs,a,id,true)?;let b=bytes(a,"data",fs.limits.max_request_bytes)?;let n=fs.write(ino,number(a,"offset")?,&b,id,a.get("fh").and_then(Value::as_u64).filter(|v|*v!=0))?;Ok(json!({"written":n}))},
  "truncate"=>{fs.truncate(inode(fs,a,id,true)?,number(a,"size")?,id)?;Ok(json!({}))},
  "setattr"=>{
   let size=a.get("size").and_then(Value::as_u64);let fh=a.get("fh").and_then(Value::as_u64).filter(|v|*v!=0);
   let mode=a.get("mode").and_then(Value::as_u64).map(|v|v as u32);let uid=a.get("uid").and_then(Value::as_u64).map(|v|v as u32);let gid=a.get("gid").and_then(Value::as_u64).map(|v|v as u32);let atime=a.get("atime_ns").and_then(Value::as_u64);let mtime=a.get("mtime_ns").and_then(Value::as_u64);
   // Linux FUSE writeback can flush timestamps through a write-only handle.
   let timestamps_only = size.is_none() && mode.is_none() && uid.is_none() && gid.is_none() && (atime.is_some() || mtime.is_some());
   let ino=if timestamps_only && fh.is_some(){
       inode(fs,a,id,false).or_else(|error| if error.code == libc::EBADF { inode(fs,a,id,true) } else { Err(error) })?
   }else{inode(fs,a,id,size.is_some())?};
   fs.validate_setattr(ino,mode,uid,gid,atime,mtime,id)?;
   if let Some(size)=size{fs.truncate_with_handle(ino,size,id,fh)?;}
   Ok(json!(fs.setattr(ino,mode,uid,gid,atime,mtime,id)?))
  },
  "unlink"|"rmdir"=>{fs.unlink(string(a,"path")?,op=="rmdir",id)?;Ok(json!({}))},
  "rename"=>{fs.rename(string(a,"source")?,string(a,"target")?,a.get("flags").and_then(Value::as_u64).unwrap_or(0)as u32,id)?;Ok(json!({}))},
  "link"=>{let source=if let Some(i)=a.get("ino").and_then(Value::as_u64){i}else{fs.resolve(string(a,"source")?,id)?};Ok(json!(fs.link(source,string(a,"target")?,id)?))},
  "readlink"=>{let n=fs.inode(inode(fs,a,id,false)?)?;if n.stat.kind!=Kind::Symlink{return Err(Error::new(libc::EINVAL,"not symlink"));}Ok(json!({"target":n.target}))},
  "flush"=>{
   // POSIX close(2) reports f_op->flush errors, so FLUSH must stay tolerant of
   // a handle/inode that is already gone (unlinked last close, rename races).
   // The op performs no mutation; per-op authorization happens on the next
   // real operation.
   if let Some(fh)=a.get("fh").and_then(Value::as_u64).filter(|v|*v!=0){
    let _=fs.handle_inode(fh,id,true).or_else(|_|fs.handle_inode(fh,id,false));
   }else if let Some(i)=a.get("ino").and_then(Value::as_u64).filter(|v|*v!=0){
    let _=fs.inode(i);
   }else{
    let _=inode(fs,a,id,false);
   }
   Ok(json!({"published":true}))},
  "fsync"=>{if let Some(fh)=a.get("fh").and_then(Value::as_u64).filter(|v|*v!=0){fs.handle_inode(fh,id,true).or_else(|_|fs.handle_inode(fh,id,false))?;}else{let i=inode(fs,a,id,false)?;fs.inode(i)?.acl.check(id,2).or_else(|_|fs.inode(i)?.acl.check(id,4))?;}fs.sync()?;Ok(json!({"durable":true,"generation":fs.durable_generation()}))},
  "clone"=>Ok(json!(fs.clone_tree(string(a,"source")?,string(a,"target")?,id)?)),
  "snapshot"=>{let s=fs.snapshot_deferred(string(a,"path")?,string(a,"name")?,id)?;Ok(json!({"name":s.name,"path":s.path,"created_ns":s.created_ns,"durable":true}))},
  "snapshots"=>Ok(Value::Array(fs.snapshots.values().filter(|s|s.tree.inodes.get(&s.root).map_or_else(||id.uid==0&&s.tree.inodes.cold_page_digest(s.root>>dtfs_core::model::INODE_PAGE_SHIFT).is_some(),|n|n.acl.check(id,4).is_ok())).map(|s|snapshot_entry(fs,s)).collect())),
  "snapshot_delete"=>{drop(fs.delete_snapshot_deferred(string(a,"name")?,id)?);Ok(json!({}))},
  "acl_get"=>{let n=fs.inode(inode(fs,a,id,false)?)?;n.acl.check(id,4)?;Ok(json!(n.acl))},
  "acl_set"=>{let acl:Acl=serde_json::from_value(a.get("acl").cloned().ok_or_else(||Error::new(libc::EINVAL,"missing acl"))?)?;fs.set_acl(inode(fs,a,id,false)?,acl,id)?;Ok(json!({}))},
  "xattr_get"=>Ok(json!({"data":STANDARD.encode(fs.xattr_or_lazy_digest(inode(fs,a,id,false)?,string(a,"name")?,id)?)})),
  "xattr_list"=>{let n=fs.inode(inode(fs,a,id,false)?)?;n.acl.check(id,4)?;Ok(json!({"names":n.xattrs.keys().collect::<Vec<_>>()}))},
  "xattr_set"|"xattr_remove"=>{let v=if op=="xattr_set"{Some(bytes(a,"data",65536)?)}else{None};fs.set_xattr(inode(fs,a,id,true)?,string(a,"name")?,v,a.get("flags").and_then(Value::as_i64).unwrap_or(0)as i32,id)?;Ok(json!({}))},
  "access"=>{let i=inode(fs,a,id,false)?;let mut who=id.clone();if id.uid==0{who.uid=a.get("uid").and_then(Value::as_u64).unwrap_or(0)as u32;who.gid=a.get("gid").and_then(Value::as_u64).unwrap_or(0)as u32;}fs.inode(i)?.acl.check(&who,a.get("mask").and_then(Value::as_u64).unwrap_or(0)as u8)?;Ok(json!({}))},
  "statfs"=>{let used=fs.logical_used();let total=STATFS_ADVERTISED_BYTES;Ok(json!({"blocks":total/4096,"bfree":total.saturating_sub(used)/4096,"bavail":total.saturating_sub(used)/4096,"files":fs.limits.max_inodes,"ffree":fs.limits.max_inodes.saturating_sub(fs.tree().inodes.len())}))},
  "capacity"=>{let used=fs.logical_used();let total=STATFS_ADVERTISED_BYTES;Ok(json!({"total_bytes":total,"used_bytes":used,"available_bytes":total.saturating_sub(used)}))},
  "usage"=>{let i=inode(fs,a,id,false)?;fs.inode(i)?.acl.check(id,4)?;let refresh=a.get("refresh").and_then(Value::as_bool).unwrap_or(false);let s=crate::usage::query(fs.tree(),i,refresh);Ok(json!({"used_bytes":s.used_bytes,"files":s.files,"age_ms":s.age_ms,"state":s.state,"source":"cache"}))},
  "list_limit_set"=>{fs.list_limit_set(string(a,"path")?,number(a,"entries")?as usize,id)?;Ok(json!({}))},
  "whoami"=>Ok(json!({"uid":id.uid,"gid":id.gid})),
  "refresh"=>Ok(json!({"generation":fs.tree().generation})),
  "ioctl"=>{let data=bytes(a,"data",8)?;let out=fs.ioctl(inode(fs,a,id,false)?,number(a,"cmd")?as u32,&data,number(a,"out_size")?as usize,id)?;Ok(json!({"data":STANDARD.encode(out)}))},
  "quota_set"=>{fs.quota_set(string(a,"path")?,number(a,"bytes")?,id)?;Ok(json!({}))},
  "quota_get"=>{let(bytes,used)=fs.quota_get(string(a,"path")?,id)?;Ok(json!({"bytes":bytes,"used":used}))},
  "remove_tree"=>{fs.remove_tree(string(a,"path")?,id)?;Ok(json!({}))},
  "fallocate"=>{let fh=a.get("fh").and_then(Value::as_u64).filter(|v|*v!=0);fs.fallocate_with_handle(inode(fs,a,id,true)?,number(a,"offset")?,number(a,"length")?,a.get("mode").and_then(Value::as_i64).unwrap_or(0)as i32,id,fh)?;Ok(json!({}))},
  "lseek"=>Ok(json!({"offset":fs.lseek(inode(fs,a,id,false)?,number(a,"offset")?,number(a,"whence")?as i32)?})),
  "probe_content"=>{let expected=string(a,"digest")?;let i=match fs.resolve(string(a,"path")?,id){Ok(i)=>i,Err(e)if e.code==libc::ENOENT=>return Ok(json!({"match":false})),Err(e)=>return Err(e)};fs.inode(i)?.acl.check(id,6)?;let stat=fs.stat(i)?;if stat.kind!=Kind::File||stat.size!=number(a,"size")?{return Ok(json!({"match":false}));}let mut hash=Sha256::new();let mut pos=0;while pos<stat.size{let b=fs.read(i,pos,(stat.size-pos).min(1<<20)as usize,id,false)?;hash.update(&b);pos+=b.len()as u64;}Ok(json!({"match":hex::encode(hash.finalize())==expected}))},
  "status"=>Ok(status_json(fs,extras)),
  "gc"=>{if id.uid!=0{return Err(Error::new(libc::EPERM,"admin required"));}Ok(json!({"reclaimed":fs.gc()?}))},
  _=>Err(Error::new(libc::ENOSYS,format!("unsupported operation {op}")))
 }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dtfs_core::{
        model::Limits,
        storage::{Chunks, FileBackend},
    };
    use std::sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    };
    static SERIAL: AtomicU64 = AtomicU64::new(0);
    struct Fixture {
        root: std::path::PathBuf,
        fs: Fs,
    }
    impl Fixture {
        fn new() -> Self {
            let root = std::env::temp_dir().join(format!(
                "dtfs-rpc-csidata-{}-{}",
                std::process::id(),
                SERIAL.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = std::fs::remove_dir_all(&root);
            std::fs::create_dir(&root).unwrap();
            let limits = Limits::default();
            let backend = Arc::new(FileBackend::new(root.join("backend")).unwrap());
            let chunks = Arc::new(
                Chunks::new(
                    root.join("cache"),
                    backend,
                    limits.hot_bytes,
                    limits.disk_bytes,
                )
                .unwrap(),
            );
            let fs = Fs::new(chunks, limits).unwrap();
            Self { root, fs }
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }
    fn mkdir(fs: &mut Fs, path: &str, id: &Identity) {
        dispatch(fs, "mkdir", &json!({"path": path}), id).unwrap();
    }
    #[test]
    fn usage_op_reports_subtree_bytes_and_honors_refresh() {
        crate::usage::reset_for_test();
        let mut f = Fixture::new();
        let id = Identity::root();
        mkdir(&mut f.fs, "/u", &id);
        dispatch(&mut f.fs, "create", &json!({"path": "/u/a"}), &id).unwrap();
        dispatch(&mut f.fs, "create", &json!({"path": "/u/b"}), &id).unwrap();
        let payload = STANDARD.encode([7u8; 4096]);
        dispatch(
            &mut f.fs,
            "write",
            &json!({"path": "/u/a", "offset": 0, "data": payload}),
            &id,
        )
        .unwrap();
        let first = dispatch(&mut f.fs, "usage", &json!({"path": "/u"}), &id).unwrap();
        assert_eq!(first["state"], "normal");
        assert_eq!(first["used_bytes"].as_u64().unwrap(), 4096);
        assert_eq!(first["files"].as_u64().unwrap(), 3, "dir + two files");
        // Cached hit: the value is served without re-walking.
        let second = dispatch(&mut f.fs, "usage", &json!({"path": "/u"}), &id).unwrap();
        assert_eq!(second["used_bytes"].as_u64().unwrap(), 4096);
        // Growth inside the TTL needs an explicit refresh.
        dispatch(
            &mut f.fs,
            "write",
            &json!({"path": "/u/b", "offset": 0, "data": STANDARD.encode([9u8; 2048])}),
            &id,
        )
        .unwrap();
        let stale = dispatch(&mut f.fs, "usage", &json!({"path": "/u"}), &id).unwrap();
        assert_eq!(stale["used_bytes"].as_u64().unwrap(), 4096, "cached within TTL");
        let fresh = dispatch(
            &mut f.fs,
            "usage",
            &json!({"path": "/u", "refresh": true}),
            &id,
        )
        .unwrap();
        assert_eq!(fresh["used_bytes"].as_u64().unwrap(), 6144);
    }
    #[test]
    fn reserved_csidata_root_rejects_remove_and_rename() {
        let mut f = Fixture::new();
        let id = Identity::root();
        mkdir(&mut f.fs, "/.csidata", &id);
        mkdir(&mut f.fs, "/.csidata/Ab3dE9xZ", &id);
        mkdir(&mut f.fs, "/other", &id);
        for path in ["/.csidata", "/.csidata/", "//.csidata", "/.csidata/."] {
            for op in ["unlink", "rmdir", "remove_tree"] {
                let err = dispatch(&mut f.fs, op, &json!({"path": path}), &id).unwrap_err();
                assert_eq!(err.code, libc::EPERM, "{op} {path}");
            }
            let err = dispatch(
                &mut f.fs,
                "rename",
                &json!({"source": path, "target": "/elsewhere"}),
                &id,
            )
            .unwrap_err();
            assert_eq!(err.code, libc::EPERM, "rename source {path}");
            let err = dispatch(
                &mut f.fs,
                "rename",
                &json!({"source": "/other", "target": path}),
                &id,
            )
            .unwrap_err();
            assert_eq!(err.code, libc::EPERM, "rename target {path}");
        }
        assert!(
            f.fs.resolve("/.csidata", &id).is_ok(),
            "the reserved root must survive"
        );
        assert!(f.fs.resolve("/other", &id).is_ok());
    }
    #[test]
    fn reserved_csidata_children_stay_manageable() {
        let mut f = Fixture::new();
        let id = Identity::root();
        mkdir(&mut f.fs, "/.csidata", &id);
        mkdir(&mut f.fs, "/.csidata/Ab3dE9xZ", &id);
        dispatch(
            &mut f.fs,
            "create",
            &json!({"path": "/.csidata/Ab3dE9xZ/file"}),
            &id,
        )
        .unwrap();
        dispatch(
            &mut f.fs,
            "rename",
            &json!({"source": "/.csidata/Ab3dE9xZ", "target": "/.csidata/Zz9Yy8Xx"}),
            &id,
        )
        .unwrap();
        assert!(f.fs.resolve("/.csidata/Zz9Yy8Xx/file", &id).is_ok());
        dispatch(
            &mut f.fs,
            "remove_tree",
            &json!({"path": "/.csidata/Zz9Yy8Xx"}),
            &id,
        )
        .unwrap();
        assert!(f.fs.resolve("/.csidata/Zz9Yy8Xx", &id).is_err());
        assert!(f.fs.resolve("/.csidata", &id).is_ok());
    }

    #[test]
    fn statfs_advertises_1024t_and_reports_real_used() {
        // User ruling 2026-11-16: df on a DTFS mount defaults to 1024 TiB;
        // the client capacity view is not constrained by the backend budget.
        let mut f = Fixture::new();
        let id = Identity::root();
        let blocks = STATFS_ADVERTISED_BYTES / 4096;
        let v = dispatch(&mut f.fs, "statfs", &json!({}), &id).unwrap();
        assert_eq!(v["blocks"].as_u64().unwrap(), blocks);
        assert_eq!(v["bfree"].as_u64().unwrap(), blocks);
        assert_eq!(v["bavail"].as_u64().unwrap(), blocks);
        let cap = dispatch(&mut f.fs, "capacity", &json!({}), &id).unwrap();
        assert_eq!(cap["total_bytes"].as_u64().unwrap(), STATFS_ADVERTISED_BYTES);
        assert_eq!(cap["used_bytes"].as_u64().unwrap(), 0);
        assert_eq!(
            cap["available_bytes"].as_u64().unwrap(),
            STATFS_ADVERTISED_BYTES
        );
        // used stays truthful: a written byte reduces bfree, not blocks.
        dispatch(&mut f.fs, "create", &json!({"path": "/probe"}), &id).unwrap();
        let opened = dispatch(
            &mut f.fs,
            "open",
            &json!({"path": "/probe", "flags": 1}),
            &id,
        )
        .unwrap();
        let fh = opened["fh"].as_u64().unwrap();
        dispatch(
            &mut f.fs,
            "write",
            &json!({"fh": fh, "offset": 0, "data": STANDARD.encode(b"x")}),
            &id,
        )
        .unwrap();
        let v = dispatch(&mut f.fs, "statfs", &json!({}), &id).unwrap();
        assert!(v["bfree"].as_u64().unwrap() < blocks);
        assert_eq!(v["blocks"].as_u64().unwrap(), blocks);
    }

    #[test]
    fn symlink_mode_is_0777_like_linux() {
        // A07 first real window (2026-11-20): lstat on a mounted symlink
        // reported 0644 because the FUSE/gRPC symlink dispatch carries no
        // mode and the generic create default is 0644.  Linux always reports
        // 0777 for symlinks; the native transport hardcodes it.
        let mut f = Fixture::new();
        let id = Identity::root();
        mkdir(&mut f.fs, "/links", &id);
        let made = dispatch(
            &mut f.fs,
            "symlink",
            &json!({"path": "/links/sym", "target": "/links/target"}),
            &id,
        )
        .unwrap();
        assert_eq!(made["kind"], "symlink");
        assert_eq!(made["mode"].as_u64().unwrap() & 0o7777, 0o777);
        // An explicit mode cannot make a symlink report anything but 0777.
        let forced = dispatch(
            &mut f.fs,
            "symlink",
            &json!({"path": "/links/sym2", "target": "/x", "mode": 0o644}),
            &id,
        )
        .unwrap();
        assert_eq!(forced["mode"].as_u64().unwrap() & 0o7777, 0o777);
        let via_stat = dispatch(&mut f.fs, "stat", &json!({"path": "/links/sym"}), &id)
            .unwrap();
        assert_eq!(via_stat["mode"].as_u64().unwrap() & 0o7777, 0o777);
    }
}
