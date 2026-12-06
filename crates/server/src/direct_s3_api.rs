//! v0.3 Pure-Metadata Direct S3 Control Plane (`/api/v1/direct/s3/*`).
//!
//! All 14 handlers execute pure metadata operations against `Fs` with **0 B**
//! of object payload passing through `dtfs-server`. Every endpoint:
//! - Enforces P0-4 fail-closed `act_as` identity delegation (`caller.uid == 0` only),
//! - Triggers adaptive coherence recall outside `fs.lock()` via `CoherenceHub`,
//! - Honors legacy strict exclusive claims (`fs -> claims` lock order),
//! - Releases `UploadLease` IDs strictly AFTER dropping `fs.lock()`, and
//! - Emits `CoherenceEvent`s on every namespace/metadata mutation.

use crate::{admit_write, direct_api, rpc, State};
use dtfs_core::{
    direct::{
        DirectS3ActAs, DirectS3BucketInfo, DirectS3BucketOpReply, DirectS3BucketOpRequest,
        DirectS3CopyObjectRequest, DirectS3DeleteObjectReply, DirectS3DeleteObjectRequest,
        DirectS3DeleteObjectsReply, DirectS3DeleteObjectsRequest, DirectS3DeleteResult,
        DirectS3ListBucketsReply, DirectS3ListBucketsRequest, DirectS3ListObjectsReply,
        DirectS3ListObjectsRequest, DirectS3MakeDirReply, DirectS3MakeDirRequest,
        DirectS3PublishObjectReply, DirectS3PublishObjectRequest, DirectS3StageAbortRequest,
        DirectS3StageAppendReply, DirectS3StageAppendRequest, DirectS3StageBeginReply,
        DirectS3StageBeginRequest, DirectS3StagePublishRequest, DirectS3StatPathRequest,
        DIRECT_S3_COPY_OBJECT_PATH, DIRECT_S3_CREATE_BUCKET_PATH, DIRECT_S3_DELETE_BUCKET_PATH,
        DIRECT_S3_DELETE_OBJECT_PATH, DIRECT_S3_DELETE_OBJECTS_PATH, DIRECT_S3_LIST_BUCKETS_PATH,
        DIRECT_S3_LIST_OBJECTS_PATH, DIRECT_S3_MAKE_DIR_PATH, DIRECT_S3_MAX_DELETE_KEYS,
        DIRECT_S3_PUBLISH_OBJECT_PATH, DIRECT_S3_STAGE_ABORT_PATH, DIRECT_S3_STAGE_APPEND_PATH,
        DIRECT_S3_STAGE_BEGIN_PATH, DIRECT_S3_STAGE_PUBLISH_PATH, DIRECT_S3_STAT_PATH,
    },
    fs::Fs,
    model::{Identity, Kind},
    Error, Result,
};
use serde::Deserialize;
use std::{collections::HashSet, sync::Arc};

pub fn is_direct_s3_path(path: &str) -> bool {
    matches!(
        path,
        DIRECT_S3_LIST_BUCKETS_PATH
            | DIRECT_S3_CREATE_BUCKET_PATH
            | DIRECT_S3_DELETE_BUCKET_PATH
            | DIRECT_S3_STAT_PATH
            | DIRECT_S3_LIST_OBJECTS_PATH
            | DIRECT_S3_MAKE_DIR_PATH
            | DIRECT_S3_PUBLISH_OBJECT_PATH
            | DIRECT_S3_STAGE_BEGIN_PATH
            | DIRECT_S3_STAGE_APPEND_PATH
            | DIRECT_S3_STAGE_PUBLISH_PATH
            | DIRECT_S3_STAGE_ABORT_PATH
            | DIRECT_S3_COPY_OBJECT_PATH
            | DIRECT_S3_DELETE_OBJECT_PATH
            | DIRECT_S3_DELETE_OBJECTS_PATH
    )
}

pub fn max_body_for_path(path: &str) -> usize {
    match path {
        DIRECT_S3_PUBLISH_OBJECT_PATH | DIRECT_S3_STAGE_APPEND_PATH => {
            direct_api::DIRECT_COMMIT_MAX_BODY
        }
        _ => direct_api::DIRECT_CONTROL_MAX_BODY,
    }
}

/// P0-4 fail-closed identity delegation: `act_as` is ONLY honored when the
/// authenticated Bearer account is administrator (`uid == 0`).
pub fn resolve_s3_identity(
    caller: &Identity,
    act_as: Option<&DirectS3ActAs>,
) -> Result<Identity> {
    match act_as {
        None => Ok(caller.clone()),
        Some(target) => {
            if caller.uid != 0 {
                return Err(Error::new(
                    libc::EACCES,
                    "act_as requires administrator bearer token",
                ));
            }
            Ok(Identity {
                uid: target.uid,
                gid: target.gid,
                groups: target.groups.clone(),
            })
        }
    }
}

#[derive(Deserialize, Default)]
struct CoherenceHint {
    #[serde(default)]
    mount_id: u64,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    root_path: Option<String>,
    #[serde(default)]
    prefix: Option<String>,
    #[serde(default)]
    root_prefix: Option<String>,
    #[serde(default)]
    source_path: Option<String>,
    #[serde(default)]
    target_path: Option<String>,
    #[serde(default)]
    keys: Vec<String>,
}

fn extract_coherence_targets(state: &State, route: &str, body: &[u8]) -> (u64, Vec<u64>) {
    let hint: CoherenceHint = match serde_json::from_slice(body) {
        Ok(h) => h,
        Err(_) => return (0, Vec::new()),
    };
    let mount_id = hint.mount_id;
    let mut paths: Vec<String> = Vec::new();
    match route {
        DIRECT_S3_LIST_BUCKETS_PATH => {
            let root = hint
                .root_prefix
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or("/");
            paths.push(root.to_owned());
        }
        DIRECT_S3_LIST_OBJECTS_PATH => {
            if let Some(root) = hint.root_path {
                let dir_part = hint
                    .prefix
                    .as_deref()
                    .and_then(|p| p.rfind('/').map(|pos| &p[..pos]))
                    .unwrap_or("");
                if dir_part.is_empty() {
                    paths.push(root);
                } else {
                    paths.push(format!("{}/{}", root.trim_end_matches('/'), dir_part));
                }
            }
        }
        DIRECT_S3_COPY_OBJECT_PATH => {
            if let Some(src) = hint.source_path {
                paths.push(src);
            }
            if let Some(dst) = hint.target_path {
                paths.push(dst);
            }
        }
        DIRECT_S3_DELETE_OBJECTS_PATH => {
            if let Some(root) = hint.root_path {
                if !hint.keys.is_empty() && hint.keys.len() <= 64 {
                    let base = root.trim_end_matches('/');
                    for k in &hint.keys {
                        let k = k.trim_end_matches('/');
                        if !k.is_empty() {
                            paths.push(format!("{base}/{k}"));
                        }
                    }
                } else {
                    paths.push(root);
                }
            }
        }
        DIRECT_S3_STAGE_APPEND_PATH | DIRECT_S3_STAGE_ABORT_PATH => {
            // Staged inodes are unlinked (nlink == 0) until stage-publish.
            return (mount_id, Vec::new());
        }
        _ => {
            if let Some(p) = hint.path {
                paths.push(p);
            }
        }
    }
    let mut seen = HashSet::new();
    let mut targets = Vec::new();
    for p in paths {
        let ino = state
            .coherence
            .resolve_nearest_existing_ino_faultable(&state.fs, &p);
        if seen.insert(ino) {
            targets.push(ino);
        }
    }
    (mount_id, targets)
}

/// Async zero-blocking-thread recall before acquiring `fs` on `coherence_listen`.
/// Offloads JSON parsing, path resolution (`fs.read()`), and batched recall
/// collection (`collect_recalls_for_access_batch`) onto `tokio::task::spawn_blocking`
/// gated by `direct_blocking_sem`, then releases the blocking thread & permit
/// before awaiting `PendingRecallWait` signals asynchronously via `Notify`.
pub async fn ensure_coherence_async(
    state: Arc<State>,
    route: String,
    body: Vec<u8>,
    direct_blocking_sem: Arc<tokio::sync::Semaphore>,
) -> Result<Vec<u8>> {
    if state.coherence.active_single_writers() == 0 {
        state.coherence.note_external_activity(0);
        return Ok(body);
    }
    if matches!(
        route.as_str(),
        DIRECT_S3_STAGE_APPEND_PATH | DIRECT_S3_STAGE_ABORT_PATH
    ) {
        return Ok(body);
    }
    let permit = direct_blocking_sem
        .acquire_owned()
        .await
        .map_err(|_| Error::new(libc::EIO, "direct s3 blocking gate closed"))?;
    let st = Arc::clone(&state);
    let (body, waits) = tokio::task::spawn_blocking(
        move || -> Result<(Vec<u8>, Vec<crate::coherence::PendingRecallWait>)> {
            let _permit = permit;
            let (mount_id, targets) = extract_coherence_targets(&st, &route, &body);
            let waits = st
                .coherence
                .collect_recalls_for_access_batch(&st.fs, mount_id, &targets)?;
            Ok((body, waits))
        },
    )
    .await
    .map_err(|_| Error::new(libc::EIO, "direct s3 coherence worker panicked"))??;
    state.coherence.await_recalls_async(waits).await;
    Ok(body)
}

/// Bounded synchronous recall for legacy sync HTTP `listen`.
pub fn ensure_coherence_blocking(state: &State, route: &str, body: &[u8]) -> Result<()> {
    if state.coherence.active_single_writers() == 0 {
        state.coherence.note_external_activity(0);
        return Ok(());
    }
    let (mount_id, targets) = extract_coherence_targets(state, route, body);
    state.coherence.ensure_coherent_access_batch_blocking(
        &state.fs,
        mount_id,
        &targets,
        &state.sync_recall_gate,
    )
}

fn nearest_existing_targets(fs: &Fs, path: &str, id: &Identity) -> Result<Vec<u64>> {
    let mut targets = Vec::new();
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "/" {
        targets.push(fs.tree().root);
        return Ok(targets);
    }
    match fs.resolve(trimmed, id) {
        Ok(ino) => targets.push(ino),
        Err(err) if err.is_page_fault() => return Err(err),
        Err(_) => {}
    }
    let mut cur = trimmed;
    while let Some((parent, _)) = cur.rsplit_once('/') {
        let p = if parent.is_empty() { "/" } else { parent };
        match fs.resolve(p, id) {
            Ok(ino) => {
                targets.push(ino);
                break;
            }
            Err(err) if err.is_page_fault() => return Err(err),
            Err(_) => {}
        }
        if parent.is_empty() {
            break;
        }
        cur = parent;
    }
    if targets.is_empty() {
        targets.push(fs.tree().root);
    }
    targets.sort_unstable();
    targets.dedup();
    Ok(targets)
}

fn enforce_strict_claims(
    state: &State,
    fs: &Fs,
    id: &Identity,
    mount_id: u64,
    targets: &[u64],
) -> Result<()> {
    crate::transport_claim_gate_for(state, fs, id, mount_id, targets)
}

fn is_hidden_bucket_name(name: &str) -> bool {
    name == ".csidata" || name.starts_with(".dtfs")
}

fn guard_bucket_path(op: &str, path: &str) -> Result<String> {
    let trimmed = path.trim_end_matches('/');
    if !trimmed.starts_with('/') || trimmed.len() <= 1 || trimmed.as_bytes().contains(&0) {
        return Err(Error::new(libc::EINVAL, "invalid bucket path"));
    }
    rpc::guard_reserved_root(op, &[trimmed])?;
    let leaf = trimmed.rsplit('/').next().unwrap_or("");
    if leaf.is_empty() || leaf == "." || leaf == ".." || is_hidden_bucket_name(leaf) {
        return Err(Error::new(libc::EPERM, "reserved bucket name"));
    }
    Ok(trimmed.to_owned())
}

fn validate_delete_key(key: &str) -> Result<bool> {
    if key.is_empty() || key.len() > 1024 || key.as_bytes().contains(&0) {
        return Err(Error::new(libc::EINVAL, "invalid S3 delete key"));
    }
    let is_dir_marker = key.ends_with('/');
    let trimmed = key.strip_suffix('/').unwrap_or(key);
    if trimmed.is_empty() {
        return Err(Error::new(libc::EINVAL, "invalid S3 delete key"));
    }
    for part in trimmed.split('/') {
        if part.is_empty() || part == "." || part == ".." || part.len() > 255 {
            return Err(Error::new(libc::EINVAL, "invalid S3 delete key segment"));
        }
    }
    Ok(is_dir_marker)
}

/// Dispatch any of the 14 `/api/v1/direct/s3/*` endpoints AFTER coherence recall
/// has already completed outside `fs.lock()`.
pub fn dispatch_after_coherence(
    state: &State,
    route: &str,
    body: &[u8],
    caller: &Identity,
) -> Result<Vec<u8>> {
    match route {
        DIRECT_S3_LIST_BUCKETS_PATH => handle_list_buckets(state, body, caller),
        DIRECT_S3_CREATE_BUCKET_PATH => handle_create_bucket(state, body, caller),
        DIRECT_S3_DELETE_BUCKET_PATH => handle_delete_bucket(state, body, caller),
        DIRECT_S3_STAT_PATH => handle_stat_path(state, body, caller),
        DIRECT_S3_LIST_OBJECTS_PATH => handle_list_objects(state, body, caller),
        DIRECT_S3_MAKE_DIR_PATH => handle_make_dir(state, body, caller),
        DIRECT_S3_PUBLISH_OBJECT_PATH => handle_publish_object(state, body, caller),
        DIRECT_S3_STAGE_BEGIN_PATH => handle_stage_begin(state, body, caller),
        DIRECT_S3_STAGE_APPEND_PATH => handle_stage_append(state, body, caller),
        DIRECT_S3_STAGE_PUBLISH_PATH => handle_stage_publish(state, body, caller),
        DIRECT_S3_STAGE_ABORT_PATH => handle_stage_abort(state, body, caller),
        DIRECT_S3_COPY_OBJECT_PATH => handle_copy_object(state, body, caller),
        DIRECT_S3_DELETE_OBJECT_PATH => handle_delete_object(state, body, caller),
        DIRECT_S3_DELETE_OBJECTS_PATH => handle_delete_objects(state, body, caller),
        _ => Err(Error::new(libc::ENOENT, "unknown direct s3 route")),
    }
}

/// Full synchronous entry point for legacy `listen` (runs bounded sync recall
/// then dispatches the handler).
pub fn handle_sync(
    state: &State,
    route: &str,
    body: &[u8],
    caller: &Identity,
) -> Result<Vec<u8>> {
    ensure_coherence_blocking(state, route, body)?;
    dispatch_after_coherence(state, route, body, caller)
}

fn handle_list_buckets(state: &State, body: &[u8], caller: &Identity) -> Result<Vec<u8>> {
    let req: DirectS3ListBucketsRequest = if body.is_empty() {
        DirectS3ListBucketsRequest {
            root_prefix: None,
            act_as: None,
        }
    } else {
        serde_json::from_slice(body)
            .map_err(|_| Error::new(libc::EINVAL, "invalid direct s3 list-buckets JSON"))?
    };
    let eff_id = resolve_s3_identity(caller, req.act_as.as_ref())?;
    let root_path = req
        .root_prefix
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or("/");
    let buckets = state.fs_read_faultable(|fs| {
        let root_ino = fs.resolve(root_path, &eff_id)?;
        let entries = fs.list(root_ino, &eff_id)?;
        Ok(entries
            .into_iter()
            .filter(|(name, stat)| stat.kind == Kind::Dir && !is_hidden_bucket_name(name))
            .map(|(name, stat)| DirectS3BucketInfo {
                name,
                ino: stat.ino,
                ctime_ns: stat.ctime_ns,
                mtime_ns: stat.mtime_ns,
            })
            .collect())
    })?;
    let reply = DirectS3ListBucketsReply {
        buckets,
        coherence_seq: state.coherence.current_seq(),
    };
    serde_json::to_vec(&reply).map_err(Into::into)
}

fn handle_create_bucket(state: &State, body: &[u8], caller: &Identity) -> Result<Vec<u8>> {
    let req: DirectS3BucketOpRequest = serde_json::from_slice(body)
        .map_err(|_| Error::new(libc::EINVAL, "invalid direct s3 create-bucket JSON"))?;
    let eff_id = resolve_s3_identity(caller, req.act_as.as_ref())?;
    let path = guard_bucket_path("bucket create", &req.path)?;
    let (stat, parent_ino, new_gen, dir_gen, name) = state.fs_write_faultable(|fs| {
        let targets = nearest_existing_targets(fs, &path, &eff_id)?;
        enforce_strict_claims(state, fs, &eff_id, req.mount_id, &targets)?;
        admit_write(state, fs, "direct_s3_create_bucket", 0)?;
        let stat = fs.create(&path, Kind::Dir, 0o755, &eff_id, None)?;
        let node = fs.inode(stat.ino)?;
        let parent_ino = node.parent;
        let new_gen = node.generation;
        let name = node.name.clone();
        let dir_gen = fs.inode(parent_ino).map(|p| p.generation).unwrap_or(0);
        Ok((stat, parent_ino, new_gen, dir_gen, name))
    })?;
    let seq = state.coherence.emit_entry_changed(
        req.mount_id,
        parent_ino,
        stat.ino,
        None,
        Some(name),
        new_gen,
        dir_gen,
    );
    let reply = DirectS3BucketOpReply {
        stat: Some(stat),
        coherence_seq: seq,
    };
    serde_json::to_vec(&reply).map_err(Into::into)
}

fn handle_delete_bucket(state: &State, body: &[u8], caller: &Identity) -> Result<Vec<u8>> {
    let req: DirectS3BucketOpRequest = serde_json::from_slice(body)
        .map_err(|_| Error::new(libc::EINVAL, "invalid direct s3 delete-bucket JSON"))?;
    let eff_id = resolve_s3_identity(caller, req.act_as.as_ref())?;
    let path = guard_bucket_path("bucket delete", &req.path)?;
    let (parent_ino, ino, dir_gen, name) = state.fs_write_faultable(|fs| {
        let targets = nearest_existing_targets(fs, &path, &eff_id)?;
        enforce_strict_claims(state, fs, &eff_id, req.mount_id, &targets)?;
        admit_write(state, fs, "direct_s3_delete_bucket", 0)?;
        let ino = fs.resolve(&path, &eff_id)?;
        let (parent_ino, name) = {
            let n = fs.inode(ino)?;
            (n.parent, n.name.clone())
        };
        fs.unlink(&path, true, &eff_id)?;
        let dir_gen = fs.inode(parent_ino).map(|p| p.generation).unwrap_or(0);
        Ok((parent_ino, ino, dir_gen, name))
    })?;
    let seq = state.coherence.emit_entry_changed(
        req.mount_id,
        parent_ino,
        ino,
        Some(ino),
        Some(name),
        0,
        dir_gen,
    );
    let reply = DirectS3BucketOpReply {
        stat: None,
        coherence_seq: seq,
    };
    serde_json::to_vec(&reply).map_err(Into::into)
}

fn handle_stat_path(state: &State, body: &[u8], caller: &Identity) -> Result<Vec<u8>> {
    let req: DirectS3StatPathRequest = serde_json::from_slice(body)
        .map_err(|_| Error::new(libc::EINVAL, "invalid direct s3 stat-path JSON"))?;
    let eff_id = resolve_s3_identity(caller, req.act_as.as_ref())?;
    let mut reply =
        state.fs_read_faultable(|fs| fs.resolve_s3_stat(&req.path, req.need_xattrs, &eff_id))?;
    reply.coherence_seq = state.coherence.current_seq();
    serde_json::to_vec(&reply).map_err(Into::into)
}

fn handle_list_objects(state: &State, body: &[u8], caller: &Identity) -> Result<Vec<u8>> {
    let req: DirectS3ListObjectsRequest = serde_json::from_slice(body)
        .map_err(|_| Error::new(libc::EINVAL, "invalid direct s3 list-objects JSON"))?;
    let eff_id = resolve_s3_identity(caller, req.act_as.as_ref())?;
    let (items, is_truncated, next_after) =
        state.fs_read_faultable(|fs| fs.list_s3_prefix(&req, &eff_id))?;
    let reply = DirectS3ListObjectsReply {
        items,
        is_truncated,
        next_after,
        coherence_seq: state.coherence.current_seq(),
    };
    serde_json::to_vec(&reply).map_err(Into::into)
}

fn handle_make_dir(state: &State, body: &[u8], caller: &Identity) -> Result<Vec<u8>> {
    let req: DirectS3MakeDirRequest = serde_json::from_slice(body)
        .map_err(|_| Error::new(libc::EINVAL, "invalid direct s3 make-dir JSON"))?;
    let eff_id = resolve_s3_identity(caller, req.act_as.as_ref())?;
    rpc::guard_reserved_root("direct s3 make-dir", &[&req.path])?;
    let (stat, etag, parent_ino, dir_gen, name, new_gen) = state.fs_write_faultable(|fs| {
        let targets = nearest_existing_targets(fs, &req.path, &eff_id)?;
        enforce_strict_claims(state, fs, &eff_id, req.mount_id, &targets)?;
        admit_write(state, fs, "direct_s3_make_dir", 0)?;
        let (stat, etag, parent_ino, dir_gen, name) = fs.make_dir_s3(&req, &eff_id)?;
        let new_gen = fs.inode(stat.ino).map(|n| n.generation).unwrap_or(0);
        Ok((stat, etag, parent_ino, dir_gen, name, new_gen))
    })?;
    let seq = state.coherence.emit_entry_changed(
        req.mount_id,
        parent_ino,
        stat.ino,
        None,
        Some(name),
        new_gen,
        dir_gen,
    );
    let reply = DirectS3MakeDirReply {
        stat,
        etag,
        coherence_seq: seq,
    };
    serde_json::to_vec(&reply).map_err(Into::into)
}

fn handle_publish_object(state: &State, body: &[u8], caller: &Identity) -> Result<Vec<u8>> {
    let req: DirectS3PublishObjectRequest = serde_json::from_slice(body)
        .map_err(|_| Error::new(libc::EINVAL, "invalid direct s3 publish-object JSON"))?;
    let eff_id = resolve_s3_identity(caller, req.act_as.as_ref())?;
    rpc::guard_reserved_root("direct s3 publish-object", &[&req.path])?;

    let outcome = state.fs_write_faultable(|fs| {
        let targets = nearest_existing_targets(fs, &req.path, &eff_id)?;
        enforce_strict_claims(state, fs, &eff_id, req.mount_id, &targets)?;
        admit_write(state, fs, "direct_s3_publish_object", 0)?;
        fs.publish_direct_object(&req, &eff_id)
    })?;
    // Release upload leases strictly AFTER dropping `fs.lock()`, and ONLY when
    // the conditional publish succeeded (`precondition_status == 0`). On 412/304
    // precondition failure, keep `req.lease_ids` pinned so active multipart
    // uploads retain their part leases until the caller retries or aborts.
    let coherence_seq = if outcome.precondition_status == 0 {
        for lease_id in &req.lease_ids {
            state.direct.leases.release(lease_id);
        }
        let ino = outcome.stat.as_ref().map(|s| s.ino).unwrap_or(0);
        state.coherence.emit_entry_changed(
            req.mount_id,
            outcome.parent_ino,
            ino,
            outcome.replaced_ino,
            Some(outcome.name),
            outcome.new_gen,
            outcome.dir_gen,
        )
    } else {
        state.coherence.current_seq()
    };
    let reply = DirectS3PublishObjectReply {
        precondition_status: outcome.precondition_status,
        precondition_code: outcome.precondition_code.map(str::to_owned),
        precondition_message: outcome.precondition_message.map(str::to_owned),
        stat: outcome.stat,
        etag: outcome.etag,
        coherence_seq,
    };
    serde_json::to_vec(&reply).map_err(Into::into)
}

fn handle_stage_begin(state: &State, body: &[u8], caller: &Identity) -> Result<Vec<u8>> {
    let req: DirectS3StageBeginRequest = serde_json::from_slice(body)
        .map_err(|_| Error::new(libc::EINVAL, "invalid direct s3 stage-begin JSON"))?;
    let eff_id = resolve_s3_identity(caller, req.act_as.as_ref())?;
    rpc::guard_reserved_root("direct s3 stage-begin", &[&req.path])?;
    let (ino, fh) = state.fs_write_faultable(|fs| {
        let targets = nearest_existing_targets(fs, &req.path, &eff_id)?;
        enforce_strict_claims(state, fs, &eff_id, req.mount_id, &targets)?;
        admit_write(state, fs, "direct_s3_stage_begin", 0)?;
        fs.stage_begin_direct(&req.path, &eff_id)
    })?;
    serde_json::to_vec(&DirectS3StageBeginReply { ino, fh }).map_err(Into::into)
}

fn handle_stage_append(state: &State, body: &[u8], caller: &Identity) -> Result<Vec<u8>> {
    let req: DirectS3StageAppendRequest = serde_json::from_slice(body)
        .map_err(|_| Error::new(libc::EINVAL, "invalid direct s3 stage-append JSON"))?;
    let eff_id = resolve_s3_identity(caller, req.act_as.as_ref())?;
    let (appended_chunks, packs_registered) = state.fs_write_faultable(|fs| {
        admit_write(state, fs, "direct_s3_stage_append", req.ino)?;
        fs.stage_append_direct(&req, &eff_id)
    })?;
    serde_json::to_vec(&DirectS3StageAppendReply {
        appended_chunks,
        packs_registered,
    })
    .map_err(Into::into)
}

fn handle_stage_publish(state: &State, body: &[u8], caller: &Identity) -> Result<Vec<u8>> {
    let req: DirectS3StagePublishRequest = serde_json::from_slice(body)
        .map_err(|_| Error::new(libc::EINVAL, "invalid direct s3 stage-publish JSON"))?;
    let eff_id = resolve_s3_identity(caller, req.act_as.as_ref())?;
    rpc::guard_reserved_root("direct s3 stage-publish", &[&req.path])?;
    let outcome = state.fs_write_faultable(|fs| {
        let targets = nearest_existing_targets(fs, &req.path, &eff_id)?;
        enforce_strict_claims(state, fs, &eff_id, req.mount_id, &targets)?;
        admit_write(state, fs, "direct_s3_stage_publish", req.ino)?;
        fs.stage_publish_direct(&req, &eff_id)
    })?;
    // Release upload leases strictly AFTER dropping `fs.lock()`, and ONLY when
    // the conditional stage-publish succeeded (`precondition_status == 0`). On
    // 412/304 precondition failure, preserve `req.lease_ids` for active multipart parts.
    let coherence_seq = if outcome.precondition_status == 0 {
        for lease_id in &req.lease_ids {
            state.direct.leases.release(lease_id);
        }
        let ino = outcome.stat.as_ref().map(|s| s.ino).unwrap_or(0);
        state.coherence.emit_entry_changed(
            req.mount_id,
            outcome.parent_ino,
            ino,
            outcome.replaced_ino,
            Some(outcome.name),
            outcome.new_gen,
            outcome.dir_gen,
        )
    } else {
        state.coherence.current_seq()
    };
    let reply = DirectS3PublishObjectReply {
        precondition_status: outcome.precondition_status,
        precondition_code: outcome.precondition_code.map(str::to_owned),
        precondition_message: outcome.precondition_message.map(str::to_owned),
        stat: outcome.stat,
        etag: outcome.etag,
        coherence_seq,
    };
    serde_json::to_vec(&reply).map_err(Into::into)
}

fn handle_stage_abort(state: &State, body: &[u8], caller: &Identity) -> Result<Vec<u8>> {
    let req: DirectS3StageAbortRequest = serde_json::from_slice(body)
        .map_err(|_| Error::new(libc::EINVAL, "invalid direct s3 stage-abort JSON"))?;
    let eff_id = resolve_s3_identity(caller, req.act_as.as_ref())?;
    let abort_res =
        state.fs_write_faultable(|fs| fs.stage_abort_direct(req.ino, req.fh, &eff_id));
    for lease_id in &req.lease_ids {
        state.direct.leases.release(lease_id);
    }
    abort_res?;
    Ok(b"{}".to_vec())
}

fn handle_copy_object(state: &State, body: &[u8], caller: &Identity) -> Result<Vec<u8>> {
    let req: DirectS3CopyObjectRequest = serde_json::from_slice(body)
        .map_err(|_| Error::new(libc::EINVAL, "invalid direct s3 copy-object JSON"))?;
    let eff_id = resolve_s3_identity(caller, req.act_as.as_ref())?;
    rpc::guard_reserved_root("direct s3 copy-object", &[&req.target_path])?;
    let outcome = state.fs_write_faultable(|fs| {
        let targets = nearest_existing_targets(fs, &req.target_path, &eff_id)?;
        enforce_strict_claims(state, fs, &eff_id, req.mount_id, &targets)?;
        admit_write(state, fs, "direct_s3_copy_object", 0)?;
        fs.copy_direct_object(&req, &eff_id)
    })?;
    let coherence_seq = if outcome.precondition_status == 0 {
        let ino = outcome.stat.as_ref().map(|s| s.ino).unwrap_or(0);
        state.coherence.emit_entry_changed(
            req.mount_id,
            outcome.parent_ino,
            ino,
            outcome.replaced_ino,
            Some(outcome.name),
            outcome.new_gen,
            outcome.dir_gen,
        )
    } else {
        state.coherence.current_seq()
    };
    let reply = DirectS3PublishObjectReply {
        precondition_status: outcome.precondition_status,
        precondition_code: outcome.precondition_code.map(str::to_owned),
        precondition_message: outcome.precondition_message.map(str::to_owned),
        stat: outcome.stat,
        etag: outcome.etag,
        coherence_seq,
    };
    serde_json::to_vec(&reply).map_err(Into::into)
}

fn handle_delete_object(state: &State, body: &[u8], caller: &Identity) -> Result<Vec<u8>> {
    let req: DirectS3DeleteObjectRequest = serde_json::from_slice(body)
        .map_err(|_| Error::new(libc::EINVAL, "invalid direct s3 delete-object JSON"))?;
    let eff_id = resolve_s3_identity(caller, req.act_as.as_ref())?;
    rpc::guard_reserved_root("direct s3 delete-object", &[&req.path])?;
    let (deleted, parent_ino, ino, dir_gen, name) = state.fs_write_faultable(|fs| {
        let targets = nearest_existing_targets(fs, &req.path, &eff_id)?;
        enforce_strict_claims(state, fs, &eff_id, req.mount_id, &targets)?;
        admit_write(state, fs, "direct_s3_delete_object", 0)?;
        fs.delete_s3_object(&req.path, req.is_dir_marker, &eff_id)
    })?;
    let coherence_seq = if deleted {
        state.coherence.emit_entry_changed(
            req.mount_id,
            parent_ino,
            ino,
            Some(ino),
            Some(name),
            0,
            dir_gen,
        )
    } else {
        state.coherence.current_seq()
    };
    serde_json::to_vec(&DirectS3DeleteObjectReply {
        deleted,
        coherence_seq,
    })
    .map_err(Into::into)
}

fn handle_delete_objects(state: &State, body: &[u8], caller: &Identity) -> Result<Vec<u8>> {
    let req: DirectS3DeleteObjectsRequest = serde_json::from_slice(body)
        .map_err(|_| Error::new(libc::EINVAL, "invalid direct s3 delete-objects JSON"))?;
    let eff_id = resolve_s3_identity(caller, req.act_as.as_ref())?;
    if req.keys.len() > DIRECT_S3_MAX_DELETE_KEYS {
        return Err(Error::new(
            libc::EINVAL,
            "direct s3 delete-objects exceeds 1000-key bound",
        ));
    }
    let root_trimmed = req.root_path.trim_end_matches('/');
    if !req.root_path.starts_with('/') || req.root_path.as_bytes().contains(&0) {
        return Err(Error::new(libc::EINVAL, "invalid delete-objects root_path"));
    }

    // Verify root exists as directory and passes write admission before per-key deletes.
    state.fs_write_faultable(|fs| {
        admit_write(state, fs, "direct_s3_delete_objects", 0)?;
        let root_ino = fs.resolve(
            if root_trimmed.is_empty() {
                "/"
            } else {
                root_trimmed
            },
            &eff_id,
        )?;
        if fs.inode(root_ino)?.stat.kind != Kind::Dir {
            return Err(Error::new(
                libc::ENOTDIR,
                "delete-objects root is not a directory",
            ));
        }
        Ok(())
    })?;

    let mut events_to_emit = Vec::new();
    let mut results = Vec::with_capacity(req.keys.len());
    let mut idx = 0usize;
    let mut key_faults = 0usize;
    while idx < req.keys.len() {
        let mut pause_fault: Option<Vec<(u64, String)>> = None;
        {
            let mut fs = state.fs.lock()?;
            while idx < req.keys.len() {
                let key = &req.keys[idx];
                let outcome: Result<()> = (|| {
                    let is_dir_marker = validate_delete_key(key)?;
                    let trimmed_key = key.strip_suffix('/').unwrap_or(key);
                    let full_path = if root_trimmed.is_empty() {
                        format!("/{trimmed_key}")
                    } else {
                        format!("{root_trimmed}/{trimmed_key}")
                    };
                    rpc::guard_reserved_root("direct s3 delete-objects", &[&full_path])?;
                    // Per-key strict claim check so a claim on a sibling subtree never blocks unrelated keys.
                    let targets = nearest_existing_targets(&fs, &full_path, &eff_id)?;
                    enforce_strict_claims(state, &fs, &eff_id, req.mount_id, &targets)?;
                    let (deleted, parent_ino, ino, dir_gen, name) =
                        fs.delete_s3_object(&full_path, is_dir_marker, &eff_id)?;
                    if deleted {
                        events_to_emit.push((parent_ino, ino, dir_gen, name));
                    }
                    Ok(())
                })();
                match outcome {
                    Ok(()) => {
                        results.push(DirectS3DeleteResult {
                            key: key.clone(),
                            errno: 0,
                            message: String::new(),
                        });
                        idx += 1;
                        key_faults = 0;
                    }
                    Err(err)
                        if err.is_page_fault()
                            && key_faults < crate::page_store::MAX_PAGE_FAULT_RETRIES =>
                    {
                        pause_fault = Some(err.fault_pages().to_vec());
                        break;
                    }
                    Err(err) => {
                        results.push(DirectS3DeleteResult {
                            key: key.clone(),
                            errno: err.code,
                            message: err.message,
                        });
                        idx += 1;
                        key_faults = 0;
                    }
                }
            }
        }
        if let Some(faults) = pause_fault {
            key_faults += 1;
            state.resolve_cold_page_faults(&faults)?;
        }
    }

    let mut coherence_seq = state.coherence.current_seq();
    for (parent_ino, ino, dir_gen, name) in events_to_emit {
        coherence_seq = state.coherence.emit_entry_changed(
            req.mount_id,
            parent_ino,
            ino,
            Some(ino),
            Some(name),
            0,
            dir_gen,
        );
    }

    serde_json::to_vec(&DirectS3DeleteObjectsReply {
        results,
        coherence_seq,
    })
    .map_err(Into::into)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support;
    use dtfs_core::{
        direct::{
            DirectS3ChunkRef, DirectS3Conditions, DirectStorageLayout, DirectUploadLeaseRequest,
            DIRECT_MAX_PACK_BYTES, DIRECT_MIN_GC_GRACE_SECS,
        },
        model::{Limits, CHUNK},
        storage::{digest, Chunks, FileBackend},
    };
    use std::collections::BTreeMap;

    struct TempDir(std::path::PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let p = std::env::temp_dir().join(format!(
                "dtfs-ds3-{tag}-{}-{}",
                std::process::id(),
                rand::random::<u64>()
            ));
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn make_direct_state(dir: &TempDir) -> State {
        let limits = Limits::default();
        let backend = Arc::new(FileBackend::new(dir.0.join("obj")).unwrap());
        let chunks = Arc::new(
            Chunks::new(
                dir.0.join("cache"),
                backend,
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        let fs = Fs::new(chunks, limits.clone()).unwrap();
        let mut state = test_support::state(fs, &limits);
        state.direct = direct_api::DirectApi::new(
            true,
            true,
            DirectStorageLayout {
                layout_epoch: 1,
                chunk_bytes: CHUNK,
                max_pack_bytes: DIRECT_MAX_PACK_BYTES,
                gc_grace_seconds: DIRECT_MIN_GC_GRACE_SECS,
                metadata_only: true,
                targets: Vec::new(),
                local_backend: None,
            },
        );
        state
    }

    #[test]
    fn publish_and_stage_publish_preserve_leases_on_precondition_failure() {
        let dir = TempDir::new("preserve-leases-412");
        let state = make_direct_state(&dir);
        let root = Identity::root();

        // 1. Create bucket `/b` and initial object `/b/obj.txt`.
        let create_bucket = serde_json::to_vec(&DirectS3BucketOpRequest {
            path: "/b".into(),
            mount_id: 0,
            act_as: None,
        })
        .unwrap();
        dispatch_after_coherence(&state, DIRECT_S3_CREATE_BUCKET_PATH, &create_bucket, &root)
            .unwrap();

        let d0 = digest(b"initial-object");
        let init_pub = serde_json::to_vec(&DirectS3PublishObjectRequest {
            path: "/b/obj.txt".into(),
            total_size: 14,
            chunks: vec![DirectS3ChunkRef {
                chunk_index: 0,
                chunk_len: 14,
                digest: d0.clone(),
            }],
            packs: vec![],
            standalone_digests: vec![d0],
            lease_ids: vec![],
            xattrs: BTreeMap::new(),
            conditions: DirectS3Conditions::default(),
            mount_id: 0,
            act_as: None,
        })
        .unwrap();
        let init_raw =
            dispatch_after_coherence(&state, DIRECT_S3_PUBLISH_OBJECT_PATH, &init_pub, &root)
                .unwrap();
        let init_reply: DirectS3PublishObjectReply = serde_json::from_slice(&init_raw).unwrap();
        assert_eq!(init_reply.precondition_status, 0);

        // 2. Register an active upload lease for conditional publish_object (`If-None-Match: *`).
        let d1 = digest(b"conditional-replace-payload");
        let key1 = format!("chunks/{d1}");
        let lease1 = state
            .direct
            .leases
            .upsert_or_release(&DirectUploadLeaseRequest {
                lease_id: None,
                mount_id: 0,
                keys: vec![key1.clone()],
                ttl_secs: 120,
                release: false,
            })
            .unwrap();
        assert!(state.direct.leases.active_keys().contains(&key1));

        let cond_pub = serde_json::to_vec(&DirectS3PublishObjectRequest {
            path: "/b/obj.txt".into(),
            total_size: 27,
            chunks: vec![DirectS3ChunkRef {
                chunk_index: 0,
                chunk_len: 27,
                digest: d1.clone(),
            }],
            packs: vec![],
            standalone_digests: vec![d1.clone()],
            lease_ids: vec![lease1.lease_id.clone()],
            xattrs: BTreeMap::new(),
            conditions: DirectS3Conditions {
                if_none_match: Some("*".into()),
                ..Default::default()
            },
            mount_id: 0,
            act_as: None,
        })
        .unwrap();
        let cond_raw =
            dispatch_after_coherence(&state, DIRECT_S3_PUBLISH_OBJECT_PATH, &cond_pub, &root)
                .unwrap();
        let cond_reply: DirectS3PublishObjectReply = serde_json::from_slice(&cond_raw).unwrap();
        assert_eq!(cond_reply.precondition_status, 412);
        assert!(
            state.direct.leases.active_keys().contains(&key1),
            "publish_object must NOT release req.lease_ids when precondition_status == 412"
        );

        // 3. Stage-publish with failing `If-None-Match: *` MUST also preserve active multipart leases.
        let begin_raw = dispatch_after_coherence(
            &state,
            DIRECT_S3_STAGE_BEGIN_PATH,
            &serde_json::to_vec(&DirectS3StageBeginRequest {
                path: "/b/obj.txt".into(),
                mount_id: 0,
                act_as: None,
            })
            .unwrap(),
            &root,
        )
        .unwrap();
        let begin_reply: DirectS3StageBeginReply = serde_json::from_slice(&begin_raw).unwrap();

        let d2 = digest(b"multipart-staged-payload");
        let key2 = format!("chunks/{d2}");
        let lease2 = state
            .direct
            .leases
            .upsert_or_release(&DirectUploadLeaseRequest {
                lease_id: None,
                mount_id: 0,
                keys: vec![key2.clone()],
                ttl_secs: 120,
                release: false,
            })
            .unwrap();
        assert!(state.direct.leases.active_keys().contains(&key2));

        dispatch_after_coherence(
            &state,
            DIRECT_S3_STAGE_APPEND_PATH,
            &serde_json::to_vec(&DirectS3StageAppendRequest {
                ino: begin_reply.ino,
                fh: begin_reply.fh,
                chunks: vec![DirectS3ChunkRef {
                    chunk_index: 0,
                    chunk_len: 24,
                    digest: d2.clone(),
                }],
                packs: vec![],
                standalone_digests: vec![d2],
                mount_id: 0,
                act_as: None,
            })
            .unwrap(),
            &root,
        )
        .unwrap();

        let stage_pub_raw = dispatch_after_coherence(
            &state,
            DIRECT_S3_STAGE_PUBLISH_PATH,
            &serde_json::to_vec(&DirectS3StagePublishRequest {
                ino: begin_reply.ino,
                fh: begin_reply.fh,
                path: "/b/obj.txt".into(),
                total_size: 24,
                lease_ids: vec![lease2.lease_id.clone()],
                xattrs: BTreeMap::new(),
                conditions: DirectS3Conditions {
                    if_none_match: Some("*".into()),
                    ..Default::default()
                },
                mount_id: 0,
                act_as: None,
            })
            .unwrap(),
            &root,
        )
        .unwrap();
        let stage_pub_reply: DirectS3PublishObjectReply =
            serde_json::from_slice(&stage_pub_raw).unwrap();
        assert_eq!(stage_pub_reply.precondition_status, 412);
        assert!(
            state.direct.leases.active_keys().contains(&key2),
            "stage_publish must NOT release req.lease_ids when precondition_status == 412"
        );

        // 4. Succeeding publish_object (`precondition_status == 0`) DOES release its lease_id.
        let ok_pub = serde_json::to_vec(&DirectS3PublishObjectRequest {
            path: "/b/obj.txt".into(),
            total_size: 27,
            chunks: vec![DirectS3ChunkRef {
                chunk_index: 0,
                chunk_len: 27,
                digest: d1.clone(),
            }],
            packs: vec![],
            standalone_digests: vec![d1],
            lease_ids: vec![lease1.lease_id],
            xattrs: BTreeMap::new(),
            conditions: DirectS3Conditions::default(),
            mount_id: 0,
            act_as: None,
        })
        .unwrap();
        let ok_raw =
            dispatch_after_coherence(&state, DIRECT_S3_PUBLISH_OBJECT_PATH, &ok_pub, &root)
                .unwrap();
        let ok_reply: DirectS3PublishObjectReply = serde_json::from_slice(&ok_raw).unwrap();
        assert_eq!(ok_reply.precondition_status, 0);
        assert!(
            !state.direct.leases.active_keys().contains(&key1),
            "publish_object must release req.lease_ids once precondition_status == 0"
        );
        assert!(
            state.direct.leases.active_keys().contains(&key2),
            "unrelated active multipart lease must remain pinned"
        );
    }
}
