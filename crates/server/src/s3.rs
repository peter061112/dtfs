//! Path-style S3 ingress. Authentication must be completed by the HTTP caller.
//! Staging memory, object responses and recursive listing all have explicit bounds.
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use dtfs_core::{
    fs::Fs,
    model::{Identity, Kind, Stat},
    storage::digest,
    Error, Result,
};
use rand::RngCore;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};

pub struct Response {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

/// GET/HEAD metadata plan resolved under the authority lock; payload is read
/// afterwards through `ReadLease`s with no lock held.
pub struct GetPlan {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub ino: u64,
    pub offset: u64,
    pub length: u64,
}

pub enum GetOutcome {
    Plan(GetPlan),
    Response(Response),
}
impl Response {
    fn new(status: u16, content_type: &str, body: impl Into<Vec<u8>>) -> Self {
        let body = body.into();
        Self {
            status,
            headers: BTreeMap::from([
                ("content-type".into(), content_type.into()),
                ("content-length".into(), body.len().to_string()),
            ]),
            body,
        }
    }
    fn xml(body: String) -> Self {
        Self::new(200, "application/xml", body)
    }
    fn empty(status: u16) -> Self {
        Self::new(status, "application/xml", Vec::new())
    }
    fn header(mut self, key: &str, value: impl Into<String>) -> Self {
        self.headers.insert(key.into(), value.into());
        self
    }
}
struct Part {
    bytes: Vec<u8>,
    etag: String,
    modified_ns: u64,
}
struct Upload {
    uid: u32,
    path: String,
    parts: BTreeMap<u32, Part>,
    metadata: BTreeMap<String, String>,
    created: Instant,
    created_ns: u64,
}
pub struct S3 {
    uploads: BTreeMap<String, Upload>,
    staged_bytes: usize,
    max_staged_bytes: usize,
    max_uploads: usize,
    max_response_bytes: usize,
}
#[derive(Deserialize)]
struct Complete {
    #[serde(rename = "Part")]
    parts: Vec<CompletedPart>,
}
#[derive(Deserialize)]
struct CompletedPart {
    #[serde(rename = "PartNumber")]
    number: u32,
    #[serde(rename = "ETag")]
    etag: String,
}
#[derive(Deserialize)]
struct DeleteRequest {
    #[serde(rename = "Object")]
    objects: Vec<DeleteKey>,
    #[serde(rename = "Quiet", default)]
    quiet: bool,
}
#[derive(Deserialize)]
struct DeleteKey {
    #[serde(rename = "Key")]
    key: String,
}
#[derive(serde::Serialize, Deserialize)]
struct Cursor {
    bucket: String,
    prefix: String,
    delimiter: String,
    generation: u64,
    after: String,
}
const XMLNS: &str = "http://s3.amazonaws.com/doc/2006-03-01/";
impl S3 {
    pub fn new(
        max_staged_bytes: usize,
        max_uploads: usize,
        max_response_bytes: usize,
    ) -> Result<Self> {
        if max_staged_bytes == 0 || max_uploads == 0 || max_response_bytes == 0 {
            return Err(Error::new(libc::EINVAL, "S3 budgets must be positive"));
        }
        Ok(Self {
            uploads: BTreeMap::new(),
            staged_bytes: 0,
            max_staged_bytes,
            max_uploads,
            max_response_bytes,
        })
    }
    fn reap(&mut self) {
        let ids: Vec<_> = self
            .uploads
            .iter()
            .filter(|(_, u)| u.created.elapsed() > Duration::from_secs(3600))
            .map(|(id, _)| id.clone())
            .collect();
        for id in ids {
            self.remove_upload(&id);
        }
    }
    fn remove_upload(&mut self, id: &str) {
        if let Some(u) = self.uploads.remove(id) {
            self.staged_bytes = self
                .staged_bytes
                .saturating_sub(u.parts.values().map(|p| p.bytes.len()).sum::<usize>());
        }
    }
    pub fn handle(
        &mut self,
        fs: &mut Fs,
        method: &str,
        path: &str,
        query: &BTreeMap<String, String>,
        headers: &BTreeMap<String, String>,
        body: &[u8],
        id: &Identity,
    ) -> Result<Response> {
        self.reap();
        let (bucket, key) = split_path(path)?;
        for feature in [
            "acl",
            "policy",
            "versioning",
            "versions",
            "versionId",
            "object-lock",
            "tagging",
            "torrent",
            "restore",
        ] {
            if query.contains_key(feature) {
                return Ok(s3_error(
                    501,
                    "NotImplemented",
                    "This S3 subresource is not implemented",
                ));
            }
        }
        if headers.contains_key("x-amz-server-side-encryption") || headers.contains_key("x-amz-acl")
        {
            return Ok(s3_error(
                501,
                "NotImplemented",
                "Encryption and canned ACL are not enabled",
            ));
        }
        if method == "PUT" {
            validate_checksum(headers, body)?;
        }
        if method == "POST"
            && query.contains_key("uploadId")
            && headers.keys().any(|k| k.starts_with("x-amz-checksum-"))
        {
            return Ok(s3_error(
                501,
                "NotImplemented",
                "Multipart composite checksum is not implemented",
            ));
        }
        if bucket.is_empty() {
            if method != "GET" {
                return Ok(s3_error(
                    405,
                    "MethodNotAllowed",
                    "ListBuckets requires GET",
                ));
            }
            let mut xml=format!("<ListAllMyBucketsResult xmlns=\"{XMLNS}\"><Owner><ID>{}</ID><DisplayName>{}</DisplayName></Owner><Buckets>",id.uid,id.uid);
            for (name, stat) in fs.list(fs.tree().root, id)? {
                if stat.kind == Kind::Dir {
                    xml.push_str(&format!(
                        "<Bucket><Name>{}</Name><CreationDate>{}</CreationDate></Bucket>",
                        escape(&name),
                        iso_date(stat.ctime_ns)
                    ));
                }
            }
            xml.push_str("</Buckets></ListAllMyBucketsResult>");
            return Ok(Response::xml(xml));
        }
        let bucket_path = format!("/{bucket}");
        if !(method == "PUT" && key.is_empty()) {
            match fs.resolve(&bucket_path, id) {
                Ok(ino) if fs.stat(ino)?.kind == Kind::Dir => {}
                Ok(_) => {
                    return Ok(s3_error(
                        409,
                        "InvalidBucketName",
                        "Bucket collides with a file",
                    ))
                }
                Err(e) if e.code == libc::ENOENT => {
                    return Ok(s3_error(404, "NoSuchBucket", "Bucket does not exist"))
                }
                Err(e) => return Err(e),
            }
        }
        if key.is_empty() {
            match method {
                "PUT" => {
                    if id.uid != 0 {
                        return Ok(s3_error(
                            403,
                            "AccessDenied",
                            "Bucket creation requires administrator",
                        ));
                    }
                    crate::rpc::guard_reserved_root("bucket create", &[bucket_path.as_str()])?;
                    fs.create(&bucket_path, Kind::Dir, 0o755, id, None)?;
                    return Ok(Response::empty(200).header("location", bucket_path));
                }
                "DELETE" => {
                    crate::rpc::guard_reserved_root("bucket delete", &[bucket_path.as_str()])?;
                    fs.unlink(&bucket_path, true, id)?;
                    return Ok(Response::empty(204));
                }
                "HEAD" => {
                    let ino = fs.resolve(&bucket_path, id)?;
                    if fs.stat(ino)?.kind != Kind::Dir {
                        return Err(Error::new(libc::ENOTDIR, "not a bucket"));
                    }
                    fs.inode(ino)?.acl.check(id, 5)?;
                    return Ok(Response::empty(200));
                }
                "GET" if query.contains_key("uploads") => {
                    return self.list_uploads(&bucket, query, id)
                }
                "GET" => return self.list_objects(fs, &bucket, query, id),
                "POST" if query.contains_key("delete") => {
                    validate_checksum(headers, body)?;
                    return self.delete_objects(fs, &bucket, body, id);
                }
                _ => {
                    return Ok(s3_error(
                        405,
                        "MethodNotAllowed",
                        "Unsupported bucket operation",
                    ))
                }
            }
        }
        let object = format!("/{bucket}/{key}");
        let bucket_ino = fs.resolve(&bucket_path, id)?;
        if fs.stat(bucket_ino)?.kind != Kind::Dir {
            return Err(Error::new(libc::ENOTDIR, "not a bucket"));
        }
        if let Some(upload_id) = query.get("uploadId") {
            return self.multipart(
                fs, method, &object, &bucket, &key, upload_id, query, headers, body, id,
            );
        }
        if method == "POST" && query.contains_key("uploads") {
            fs.inode(bucket_ino)?.acl.check(id, 3)?;
            if self.uploads.len() >= self.max_uploads {
                return Ok(s3_error(
                    503,
                    "SlowDown",
                    "Multipart upload slot budget exhausted",
                ));
            }
            let upload_id = random_id();
            let metadata = metadata(headers)?;
            self.uploads.insert(
                upload_id.clone(),
                Upload {
                    uid: id.uid,
                    path: object,
                    parts: BTreeMap::new(),
                    metadata,
                    created: Instant::now(),
                    created_ns: dtfs_core::now_ns(),
                },
            );
            return Ok(Response::xml(format!("<InitiateMultipartUploadResult xmlns=\"{XMLNS}\"><Bucket>{}</Bucket><Key>{}</Key><UploadId>{upload_id}</UploadId></InitiateMultipartUploadResult>",escape(&bucket),escape(&key))));
        }
        match method {
            "GET" | "HEAD" => self.get_object(fs, method, &object, headers, id),
            "PUT" => {
                if let Some(failed) = conditions(fs, &object, headers, id, false)? {
                    return Ok(failed);
                }
                if let Some(source) = headers.get("x-amz-copy-source") {
                    let (source_bucket, source_key) = split_path(source)?;
                    if source_bucket.is_empty() || source_key.is_empty() {
                        return Ok(s3_error(
                            400,
                            "InvalidArgument",
                            "Copy source must name an object",
                        ));
                    }
                    let source_path = format!("/{source_bucket}/{source_key}");
                    let ino = fs.resolve(&source_path, id)?;
                    let stat = fs.stat(ino)?;
                    if stat.kind != Kind::File {
                        return Err(Error::new(libc::EINVAL, "copy source not a file"));
                    }
                    fs.inode(ino)?.acl.check(id, 4)?;
                    let mut condition_headers = BTreeMap::new();
                    for (from, to) in [
                        ("x-amz-copy-source-if-match", "if-match"),
                        ("x-amz-copy-source-if-none-match", "if-none-match"),
                    ] {
                        if let Some(v) = headers.get(from) {
                            condition_headers.insert(to.into(), v.clone());
                        }
                    }
                    if let Some(failed) =
                        conditions(fs, &source_path, &condition_headers, id, false)?
                    {
                        return Ok(failed);
                    }
                    let copied = self.copy_object(fs, ino, &object, headers, id)?;
                    return Ok(Response::xml(format!("<CopyObjectResult><ETag>{}</ETag><LastModified>{}</LastModified></CopyObjectResult>",escape(&etag(fs,copied.ino)?),iso_date(copied.mtime_ns))));
                }
                let meta = metadata(headers)?;
                let stat = publish(fs, &object, std::iter::once(body), &meta, id)?;
                Ok(Response::empty(200)
                    .header("etag", etag(fs, stat.ino)?)
                    .header("x-dtfs-durability", "pending"))
            }
            "DELETE" => {
                match fs.resolve(&object, id) {
                    Ok(ino) => {
                        if fs.stat(ino)?.kind != Kind::File {
                            return Err(Error::new(
                                libc::EISDIR,
                                "object key is not a regular file",
                            ));
                        }
                        fs.unlink(&object, false, id)?;
                    }
                    Err(e) if e.code == libc::ENOENT => {}
                    Err(e) => return Err(e),
                }
                Ok(Response::empty(204))
            }
            _ => Ok(s3_error(
                405,
                "MethodNotAllowed",
                "Unsupported object method",
            )),
        }
    }
    /// Metadata-only GET/HEAD planning: resolve, authorize, evaluate
    /// conditions, parse the range and compute response headers without
    /// touching chunk data. The caller streams payload via `prepare_read`
    /// leases outside the authority lock (audit 2026-11-11 FATAL-1).
    pub fn plan_get(
        &self,
        fs: &Fs,
        method: &str,
        path: &str,
        headers: &BTreeMap<String, String>,
        id: &Identity,
    ) -> Result<GetOutcome> {
        let ino = fs.resolve(path, id)?;
        let stat = fs.stat(ino)?;
        if stat.kind != Kind::File {
            return Err(Error::new(libc::EINVAL, "key is not a regular object"));
        }
        fs.inode(ino)?.acl.check(id, 4)?;
        if let Some(failed) = conditions(fs, path, headers, id, true)? {
            return Ok(GetOutcome::Response(failed));
        }
        let (offset, length, partial) = if let Some(range) = headers.get("range") {
            match parse_range(range, stat.size) {
                Ok((offset, length)) => (offset, length, true),
                Err(_) => {
                    return Ok(GetOutcome::Response(
                        s3_error(416, "InvalidRange", "Requested range is unsatisfiable")
                            .header("content-range", format!("bytes */{}", stat.size)),
                    ))
                }
            }
        } else {
            (0, stat.size, false)
        };
        if method != "HEAD" && length > self.max_response_bytes as u64 {
            return Ok(GetOutcome::Response(s3_error(
                503,
                "SlowDown",
                "Use bounded Range requests for this object",
            )));
        }
        let mut response = Response::empty(if partial { 206 } else { 200 })
            .header("content-type", "application/octet-stream")
            .header("content-length", length.to_string())
            .header("etag", etag(fs, ino)?)
            .header("accept-ranges", "bytes")
            .header("last-modified", http_date(stat.mtime_ns));
        if partial {
            response = response.header(
                "content-range",
                format!("bytes {}-{}/{}", offset, offset + length - 1, stat.size),
            );
        }
        for (name, value) in &fs.inode(ino)?.xattrs {
            if let Some(name) = name.strip_prefix("user.s3-meta.") {
                if let Ok(value) = std::str::from_utf8(value) {
                    response
                        .headers
                        .insert(format!("x-amz-meta-{name}"), value.into());
                }
            } else if name == "user.s3-content-type" {
                if let Ok(value) = std::str::from_utf8(value) {
                    response.headers.insert("content-type".into(), value.into());
                }
            }
        }
        Ok(GetOutcome::Plan(GetPlan {
            status: response.status,
            headers: response.headers,
            ino,
            offset,
            length,
        }))
    }

    fn get_object(
        &self,
        fs: &Fs,
        method: &str,
        path: &str,
        headers: &BTreeMap<String, String>,
        id: &Identity,
    ) -> Result<Response> {
        let plan = match self.plan_get(fs, method, path, headers, id)? {
            GetOutcome::Response(response) => return Ok(response),
            GetOutcome::Plan(plan) => plan,
        };
        let mut response = Response::empty(plan.status);
        response.headers = plan.headers;
        if method != "HEAD" {
            let mut pos = plan.offset;
            let end = plan.offset + plan.length;
            response
                .body
                .try_reserve_exact(plan.length as usize)
                .map_err(|_| Error::new(libc::ENOMEM, "S3 response allocation"))?;
            while pos < end {
                let part = fs.read(
                    plan.ino,
                    pos,
                    (end - pos).min(fs.limits.max_request_bytes as u64) as usize,
                    id,
                    false,
                )?;
                if part.is_empty() {
                    return Err(Error::new(libc::EIO, "short object"));
                }
                pos += part.len() as u64;
                response.body.extend_from_slice(&part);
            }
        }
        Ok(response)
    }
    fn copy_object(
        &self,
        fs: &mut Fs,
        source: u64,
        target: &str,
        headers: &BTreeMap<String, String>,
        id: &Identity,
    ) -> Result<Stat> {
        ensure_parents(fs, target, id)?;
        let (created_ino, handle) = fs.create_stage(target, id)?;
        let size = fs.stat(source)?.size;
        let result = (|| {
            let mut pos = 0;
            while pos < size {
                let data = fs.read(
                    source,
                    pos,
                    (size - pos).min(fs.limits.max_request_bytes as u64) as usize,
                    id,
                    false,
                )?;
                if data.is_empty() {
                    return Err(Error::new(libc::EIO, "short copy source"));
                }
                fs.write(created_ino, pos, &data, id, Some(handle))?;
                pos += data.len() as u64;
            }
            let meta: BTreeMap<String, Vec<u8>> = match headers
                .get("x-amz-metadata-directive")
                .map(String::as_str)
                .unwrap_or("COPY")
            {
                "COPY" => fs
                    .inode(source)?
                    .xattrs
                    .iter()
                    .filter(|(k, _)| k.starts_with("user.s3-"))
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
                "REPLACE" => metadata(headers)?
                    .into_iter()
                    .map(|(k, v)| (k, v.into_bytes()))
                    .collect(),
                _ => return Err(Error::new(libc::EINVAL, "invalid metadata directive")),
            };
            for (k, v) in meta {
                fs.set_xattr(created_ino, &k, Some(v), 0, id)?;
            }
            fs.setattr(created_ino, Some(0o644), None, None, None, None, id)?;
            fs.publish_stage(created_ino, target, id)
        })();
        let close = fs.close(handle, id);
        match result {
            Ok(stat) => {
                close?;
                Ok(stat)
            }
            Err(e) => Err(e),
        }
    }
    fn multipart(
        &mut self,
        fs: &mut Fs,
        method: &str,
        path: &str,
        bucket: &str,
        key: &str,
        upload_id: &str,
        query: &BTreeMap<String, String>,
        headers: &BTreeMap<String, String>,
        body: &[u8],
        id: &Identity,
    ) -> Result<Response> {
        let Some(upload) = self.uploads.get(upload_id) else {
            return Ok(s3_error(404, "NoSuchUpload", "Multipart upload not found"));
        };
        if upload.uid != id.uid || upload.path != path {
            return Ok(s3_error(
                403,
                "AccessDenied",
                "Upload does not belong to identity and key",
            ));
        }
        match method {
            "PUT" => {
                let number = query
                    .get("partNumber")
                    .and_then(|s| s.parse::<u32>().ok())
                    .filter(|n| (1..=10000).contains(n))
                    .ok_or_else(|| Error::new(libc::EINVAL, "invalid part number"))?;
                if !upload.parts.contains_key(&number) && upload.parts.len() >= 1000 {
                    return Ok(s3_error(
                        503,
                        "SlowDown",
                        "Upload part metadata budget exhausted",
                    ));
                }
                let data = if let Some(source) = headers.get("x-amz-copy-source") {
                    let (source_bucket, source_key) = split_path(source)?;
                    if source_bucket.is_empty() || source_key.is_empty() {
                        return Err(Error::new(libc::EINVAL, "invalid copy source"));
                    }
                    let source = format!("/{source_bucket}/{source_key}");
                    let ino = fs.resolve(&source, id)?;
                    let size = fs.stat(ino)?.size;
                    let (offset, length) =
                        if let Some(range) = headers.get("x-amz-copy-source-range") {
                            parse_range(range, size)?
                        } else {
                            (0, size)
                        };
                    if length > self.max_staged_bytes.saturating_sub(self.staged_bytes) as u64 {
                        return Ok(s3_error(
                            503,
                            "SlowDown",
                            "Copy part exceeds staging budget",
                        ));
                    }
                    let mut data = Vec::new();
                    data.try_reserve_exact(length as usize)
                        .map_err(|_| Error::new(libc::ENOMEM, "part copy budget"))?;
                    let mut pos = offset;
                    while pos < offset + length {
                        let bytes = fs.read(
                            ino,
                            pos,
                            (offset + length - pos).min(fs.limits.max_request_bytes as u64)
                                as usize,
                            id,
                            false,
                        )?;
                        if bytes.is_empty() {
                            return Err(Error::new(libc::EIO, "short part copy"));
                        }
                        pos += bytes.len() as u64;
                        data.extend_from_slice(&bytes);
                    }
                    data
                } else {
                    if body.len() > self.max_staged_bytes.saturating_sub(self.staged_bytes) {
                        return Ok(s3_error(503, "SlowDown", "Part exceeds staging budget"));
                    }
                    {
                        let mut data = Vec::new();
                        data.try_reserve_exact(body.len())
                            .map_err(|_| Error::new(libc::ENOMEM, "multipart part allocation"))?;
                        data.extend_from_slice(body);
                        data
                    }
                };
                let old = upload
                    .parts
                    .get(&number)
                    .map(|p| p.bytes.len())
                    .unwrap_or(0);
                let remaining = self.staged_bytes.saturating_sub(old);
                if data.len() > self.max_staged_bytes.saturating_sub(remaining) {
                    return Ok(s3_error(
                        503,
                        "SlowDown",
                        "Multipart staging budget exhausted",
                    ));
                }
                let tag = format!("\"{}\"", digest(&data));
                self.staged_bytes = remaining + data.len();
                self.uploads.get_mut(upload_id).unwrap().parts.insert(
                    number,
                    Part {
                        bytes: data,
                        etag: tag.clone(),
                        modified_ns: dtfs_core::now_ns(),
                    },
                );
                if headers.contains_key("x-amz-copy-source") {
                    Ok(Response::xml(format!(
                        "<CopyPartResult><ETag>{}</ETag></CopyPartResult>",
                        escape(&tag)
                    )))
                } else {
                    Ok(Response::empty(200).header("etag", tag))
                }
            }
            "GET" => {
                let after = query
                    .get("part-number-marker")
                    .map(|v| v.parse::<u32>())
                    .transpose()
                    .map_err(|_| Error::new(libc::EINVAL, "invalid marker"))?
                    .unwrap_or(0);
                let limit = number_param(query, "max-parts", 1000, 1000)?;
                let parts: Vec<_> = upload
                    .parts
                    .range(after.saturating_add(1)..)
                    .take(limit + 1)
                    .collect();
                let truncated = limit > 0 && parts.len() > limit;
                let mut xml=format!("<ListPartsResult xmlns=\"{XMLNS}\"><Bucket>{}</Bucket><Key>{}</Key><UploadId>{}</UploadId><IsTruncated>{truncated}</IsTruncated><MaxParts>{limit}</MaxParts><PartNumberMarker>{after}</PartNumberMarker>",escape(bucket),escape(key),escape(upload_id));
                for (n, p) in parts.iter().take(limit) {
                    xml.push_str(&format!(
                        "<Part><PartNumber>{n}</PartNumber><ETag>{}</ETag><Size>{}</Size><LastModified>{}</LastModified></Part>",
                        escape(&p.etag),
                        p.bytes.len(),iso_date(p.modified_ns)
                    ));
                }
                if truncated && limit > 0 {
                    xml.push_str(&format!(
                        "<NextPartNumberMarker>{}</NextPartNumberMarker>",
                        parts[limit - 1].0
                    ));
                }
                xml.push_str("</ListPartsResult>");
                Ok(Response::xml(xml))
            }
            "DELETE" => {
                self.remove_upload(upload_id);
                Ok(Response::empty(204))
            }
            "POST" => {
                if body.len() > 1024 * 1024 {
                    return Err(Error::new(libc::EFBIG, "complete XML too large"));
                }
                let complete: Complete = xml_parse(body)?;
                if complete.parts.is_empty() || complete.parts.len() > 10000 {
                    return Ok(s3_error(400, "InvalidPart", "Empty or oversized part list"));
                }
                let mut last = 0;
                let mut selected = Vec::new();
                for (i, part) in complete.parts.iter().enumerate() {
                    if part.number <= last {
                        return Ok(s3_error(
                            400,
                            "InvalidPartOrder",
                            "Part numbers must increase",
                        ));
                    }
                    last = part.number;
                    let Some(staged) = upload.parts.get(&part.number) else {
                        return Ok(s3_error(400, "InvalidPart", "Missing upload part"));
                    };
                    if staged.etag.trim_matches('"') != part.etag.trim_matches('"') {
                        return Ok(s3_error(400, "InvalidPart", "ETag mismatch"));
                    }
                    if i + 1 < complete.parts.len() && staged.bytes.len() < 5 * 1024 * 1024 {
                        return Ok(s3_error(
                            400,
                            "EntityTooSmall",
                            "All but last part must be at least 5 MiB",
                        ));
                    }
                    selected.push(staged.bytes.as_slice());
                }
                if let Some(failed) = conditions(fs, path, headers, id, false)? {
                    return Ok(failed);
                }
                let stat = publish(fs, path, selected.into_iter(), &upload.metadata, id)?;
                let tag = etag(fs, stat.ino)?;
                self.remove_upload(upload_id);
                Ok(Response::xml(format!("<CompleteMultipartUploadResult xmlns=\"{XMLNS}\"><Location>/{}/{}</Location><Bucket>{}</Bucket><Key>{}</Key><ETag>{}</ETag></CompleteMultipartUploadResult>",escape(bucket),escape(key),escape(bucket),escape(key),escape(&tag))))
            }
            _ => Ok(s3_error(
                405,
                "MethodNotAllowed",
                "Unsupported multipart method",
            )),
        }
    }
    fn list_uploads(
        &self,
        bucket: &str,
        query: &BTreeMap<String, String>,
        id: &Identity,
    ) -> Result<Response> {
        let prefix = query.get("prefix").map(String::as_str).unwrap_or("");
        let limit = number_param(query, "max-uploads", 1000, 1000)?;
        let root = format!("/{bucket}/");
        let mut items: Vec<_> = self
            .uploads
            .iter()
            .filter(|(_, u)| {
                u.uid == id.uid
                    && u.path.starts_with(&root)
                    && u.path[root.len()..].starts_with(prefix)
            })
            .collect();
        items.sort_by_key(|(k, u)| (&u.path, *k));
        let marker = query.get("key-marker").map(String::as_str).unwrap_or("");
        let upload_marker = query.get("upload-id-marker").map(String::as_str);
        items.retain(|(upload_id, u)| {
            let key = &u.path[root.len()..];
            key > marker || (key == marker && upload_marker.is_some_and(|m| upload_id.as_str() > m))
        });
        let truncated = limit > 0 && items.len() > limit;
        let mut xml=format!("<ListMultipartUploadsResult xmlns=\"{XMLNS}\"><Bucket>{}</Bucket><IsTruncated>{truncated}</IsTruncated><MaxUploads>{limit}</MaxUploads>",escape(bucket));
        for (upload_id, u) in items.iter().take(limit) {
            xml.push_str(&format!("<Upload><Key>{}</Key><UploadId>{}</UploadId><Initiator><ID>{}</ID></Initiator><Owner><ID>{}</ID></Owner><StorageClass>STANDARD</StorageClass><Initiated>{}</Initiated></Upload>",escape(&u.path[root.len()..]),escape(upload_id),u.uid,u.uid,iso_date(u.created_ns)));
        }
        if truncated && limit > 0 {
            let (upload_id, u) = items[limit - 1];
            xml.push_str(&format!(
                "<NextKeyMarker>{}</NextKeyMarker><NextUploadIdMarker>{}</NextUploadIdMarker>",
                escape(&u.path[root.len()..]),
                escape(upload_id)
            ));
        }
        xml.push_str("</ListMultipartUploadsResult>");
        Ok(Response::xml(xml))
    }
    fn list_objects(
        &self,
        fs: &Fs,
        bucket: &str,
        query: &BTreeMap<String, String>,
        id: &Identity,
    ) -> Result<Response> {
        if query.get("list-type").is_some_and(|v| v != "2") {
            return Ok(s3_error(
                501,
                "NotImplemented",
                "Only ListObjectsV2 is supported",
            ));
        }
        let prefix = query.get("prefix").cloned().unwrap_or_default();
        let delimiter = query.get("delimiter").cloned().unwrap_or_default();
        if !delimiter.is_empty() && delimiter != "/" {
            return Ok(s3_error(
                400,
                "InvalidArgument",
                "Only slash delimiter is supported",
            ));
        }
        let limit = number_param(query, "max-keys", 1000, 1000)?;
        let encoded = match query.get("encoding-type").map(String::as_str) {
            None => false,
            Some("url") => true,
            _ => return Err(Error::new(libc::EINVAL, "unsupported encoding-type")),
        };
        let display = |value: &str| {
            if encoded {
                uri_encode(value)
            } else {
                escape(value)
            }
        };
        let after = if let Some(token) = query.get("continuation-token") {
            if token.len() > 8192 {
                return Err(Error::new(libc::EINVAL, "cursor too long"));
            }
            let cursor: Cursor = serde_json::from_slice(
                &URL_SAFE_NO_PAD
                    .decode(token)
                    .map_err(|_| Error::new(libc::EINVAL, "invalid cursor"))?,
            )?;
            if cursor.bucket != bucket
                || cursor.prefix != prefix
                || cursor.delimiter != delimiter
                || cursor.generation != fs.tree().generation
            {
                return Ok(s3_error(
                    400,
                    "InvalidArgument",
                    "Listing cursor no longer matches namespace version",
                ));
            }
            cursor.after
        } else {
            query.get("start-after").cloned().unwrap_or_default()
        };
        let root = fs.resolve(&format!("/{bucket}"), id)?;
        let mut pending = vec![(String::new(), root)];
        let mut objects = BTreeMap::<String, Option<Stat>>::new();
        let mut inspected = 0usize;
        let mut name_bytes = 0usize;
        while let Some((dir, ino)) = pending.pop() {
            for (name, stat) in fs.list(ino, id)? {
                inspected += 1;
                if inspected > fs.limits.list_entries {
                    return Err(Error::new(
                        libc::EOVERFLOW,
                        "DirectoryListingDisabled: recursive scan budget",
                    ));
                }
                let key = format!("{dir}{name}");
                name_bytes = name_bytes
                    .checked_add(key.len().saturating_mul(6).saturating_add(512))
                    .ok_or_else(|| Error::new(libc::ENOMEM, "listing accounting overflow"))?;
                if name_bytes > self.max_response_bytes {
                    return Err(Error::new(libc::ENOMEM, "listing byte budget"));
                }
                if stat.kind == Kind::Dir {
                    pending.push((format!("{key}/"), stat.ino));
                    continue;
                }
                if stat.kind != Kind::File || !key.starts_with(&prefix) {
                    continue;
                }
                let listed = if delimiter == "/" {
                    if let Some(at) = key[prefix.len()..].find('/') {
                        format!("{}{}", prefix, &key[prefix.len()..prefix.len() + at + 1])
                    } else {
                        key.clone()
                    }
                } else {
                    key.clone()
                };
                if listed <= after {
                    continue;
                }
                if listed != key {
                    objects.insert(listed, None);
                } else {
                    objects.insert(key, Some(stat));
                }
            }
        }
        let truncated = limit > 0 && objects.len() > limit;
        let mut xml=format!("<ListBucketResult xmlns=\"{XMLNS}\"><Name>{}</Name><Prefix>{}</Prefix><Delimiter>{}</Delimiter><KeyCount>{}</KeyCount><MaxKeys>{limit}</MaxKeys><IsTruncated>{truncated}</IsTruncated>",escape(bucket),display(&prefix),display(&delimiter),objects.len().min(limit));
        let mut last = String::new();
        for (key, stat) in objects.iter().take(limit) {
            last = key.clone();
            if let Some(stat) = stat {
                xml.push_str(&format!("<Contents><Key>{}</Key><LastModified>{}</LastModified><ETag>{}</ETag><Size>{}</Size><StorageClass>STANDARD</StorageClass></Contents>",display(key),iso_date(stat.mtime_ns),escape(&etag(fs,stat.ino)?),stat.size));
            } else {
                xml.push_str(&format!(
                    "<CommonPrefixes><Prefix>{}</Prefix></CommonPrefixes>",
                    display(key)
                ));
            }
        }
        if truncated && limit > 0 {
            let token = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&Cursor {
                bucket: bucket.into(),
                prefix,
                delimiter,
                generation: fs.tree().generation,
                after: last,
            })?);
            xml.push_str(&format!(
                "<NextContinuationToken>{token}</NextContinuationToken>"
            ));
        }
        if encoded {
            xml.push_str("<EncodingType>url</EncodingType>");
        }
        xml.push_str("</ListBucketResult>");
        Ok(Response::xml(xml))
    }
    fn delete_objects(
        &self,
        fs: &mut Fs,
        bucket: &str,
        body: &[u8],
        id: &Identity,
    ) -> Result<Response> {
        if body.len() > 1024 * 1024 {
            return Err(Error::new(libc::EFBIG, "delete XML too large"));
        }
        let request: DeleteRequest = xml_parse(body)?;
        if request.objects.len() > 1000 {
            return Err(Error::new(libc::EINVAL, "at most 1000 delete keys"));
        }
        let mut xml = format!("<DeleteResult xmlns=\"{XMLNS}\">");
        for object in request.objects {
            let key = object.key;
            let result = (|| {
                validate_key(&key)?;
                let path = format!("/{bucket}/{key}");
                match fs.unlink(&path, false, id) {
                    Ok(()) => Ok(()),
                    Err(e) if e.code == libc::ENOENT => Ok(()),
                    Err(e) => Err(e),
                }
            })();
            match result {
                Ok(()) => {
                    if !request.quiet {
                        xml.push_str(&format!("<Deleted><Key>{}</Key></Deleted>", escape(&key)));
                    }
                }
                Err(e) => {
                    let (_, code) = error_code(e.code);
                    xml.push_str(&format!(
                        "<Error><Key>{}</Key><Code>{code}</Code><Message>{}</Message></Error>",
                        escape(&key),
                        escape(&e.message)
                    ));
                }
            }
        }
        xml.push_str("</DeleteResult>");
        Ok(Response::xml(xml))
    }
}
fn publish<'a>(
    fs: &mut Fs,
    path: &str,
    parts: impl Iterator<Item = &'a [u8]>,
    metadata: &BTreeMap<String, String>,
    id: &Identity,
) -> Result<Stat> {
    ensure_parents(fs, path, id)?;
    let (created_ino, handle) = fs.create_stage(path, id)?;
    let result = (|| {
        let mut offset = 0;
        for part in parts {
            for block in part.chunks(fs.limits.max_request_bytes) {
                fs.write(created_ino, offset, block, id, Some(handle))?;
                offset += block.len() as u64;
            }
        }
        for (k, v) in metadata {
            fs.set_xattr(created_ino, k, Some(v.as_bytes().to_vec()), 0, id)?;
        }
        fs.setattr(created_ino, Some(0o644), None, None, None, None, id)?;
        fs.publish_stage(created_ino, path, id)
    })();
    let close = fs.close(handle, id);
    match result {
        Ok(stat) => {
            close?;
            Ok(stat)
        }
        Err(e) => Err(e),
    }
}
fn ensure_parents(fs: &mut Fs, path: &str, id: &Identity) -> Result<()> {
    let mut current = String::new();
    let parts: Vec<_> = path.trim_start_matches('/').split('/').collect();
    for part in &parts[..parts.len().saturating_sub(1)] {
        current.push('/');
        current.push_str(part);
        match fs.resolve(&current, id) {
            Ok(ino) => {
                if fs.stat(ino)?.kind != Kind::Dir {
                    return Err(Error::new(libc::ENOTDIR, "prefix conflicts with file"));
                }
            }
            Err(e) if e.code == libc::ENOENT => {
                fs.create(&current, Kind::Dir, 0o755, id, None)?;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}
fn random_id() -> String {
    let mut bytes = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}
fn metadata(headers: &BTreeMap<String, String>) -> Result<BTreeMap<String, String>> {
    let mut result = BTreeMap::new();
    let mut size = 0;
    for (k, v) in headers {
        if let Some(key) = k.strip_prefix("x-amz-meta-") {
            if key.is_empty()
                || key.len() > 128
                || !key
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                return Err(Error::new(libc::EINVAL, "invalid metadata key"));
            }
            if v.contains(['\r', '\n']) {
                return Err(Error::new(libc::EINVAL, "invalid metadata header value"));
            }
            size += k.len() + v.len();
            if size > 8192 {
                return Err(Error::new(libc::E2BIG, "metadata budget"));
            }
            result.insert(format!("user.s3-meta.{key}"), v.clone());
        }
    }
    if let Some(v) = headers.get("content-type") {
        if v.len() > 256 || v.contains(['\r', '\n']) {
            return Err(Error::new(libc::EINVAL, "invalid content type"));
        }
        result.insert("user.s3-content-type".into(), v.clone());
    }
    Ok(result)
}
fn etag(fs: &Fs, ino: u64) -> Result<String> {
    let n = fs.inode(ino)?;
    Ok(format!(
        "\"{:x}-{:x}-{:x}\"",
        ino, n.generation, n.stat.size
    ))
}
fn conditions(
    fs: &Fs,
    path: &str,
    headers: &BTreeMap<String, String>,
    id: &Identity,
    read: bool,
) -> Result<Option<Response>> {
    let tag = match fs.resolve(path, id) {
        Ok(i) => Some(etag(fs, i)?),
        Err(e) if e.code == libc::ENOENT => None,
        Err(e) => return Err(e),
    };
    if let Some(value) = headers.get("if-match") {
        if !tag
            .as_ref()
            .is_some_and(|tag| value == "*" || value.split(',').any(|v| v.trim() == tag))
        {
            return Ok(Some(s3_error(
                412,
                "PreconditionFailed",
                "If-Match condition failed",
            )));
        }
    }
    if let Some(value) = headers.get("if-none-match") {
        if tag
            .as_ref()
            .is_some_and(|tag| value == "*" || value.split(',').any(|v| v.trim() == tag))
        {
            return Ok(Some(if read {
                Response::empty(304)
            } else {
                s3_error(412, "PreconditionFailed", "If-None-Match condition failed")
            }));
        }
    }
    Ok(None)
}
fn validate_checksum(headers: &BTreeMap<String, String>, body: &[u8]) -> Result<()> {
    for name in headers.keys().filter(|k| k.starts_with("x-amz-checksum-")) {
        if ![
            "x-amz-checksum-sha256",
            "x-amz-checksum-crc32",
            "x-amz-checksum-crc32c",
        ]
        .contains(&name.as_str())
        {
            return Err(Error::new(
                libc::EOPNOTSUPP,
                "checksum algorithm not implemented",
            ));
        }
    }
    for name in [
        "x-amz-checksum-sha256",
        "x-amz-checksum-crc32",
        "x-amz-checksum-crc32c",
    ] {
        if let Some(value) = headers.get(name) {
            let expected = STANDARD
                .decode(value)
                .map_err(|_| Error::new(libc::EINVAL, "invalid checksum encoding"))?;
            let actual = match name {
                "x-amz-checksum-sha256" => Sha256::digest(body).to_vec(),
                "x-amz-checksum-crc32" => crc(body, 0xedb88320).to_be_bytes().to_vec(),
                _ => crc(body, 0x82f63b78).to_be_bytes().to_vec(),
            };
            if expected != actual {
                return Err(Error::new(libc::EBADMSG, "checksum mismatch"));
            }
        }
    }
    if let Some(value) = headers.get("content-md5") {
        let expected = STANDARD
            .decode(value)
            .map_err(|_| Error::new(libc::EINVAL, "invalid MD5 encoding"))?;
        if expected.as_slice() != md5::Md5::digest(body).as_slice() {
            return Err(Error::new(libc::EBADMSG, "Content-MD5 mismatch"));
        }
    }
    Ok(())
}
fn crc(bytes: &[u8], polynomial: u32) -> u32 {
    let mut table = [0u32; 256];
    for (i, entry) in table.iter_mut().enumerate() {
        let mut c = i as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 {
                polynomial ^ (c >> 1)
            } else {
                c >> 1
            };
        }
        *entry = c;
    }
    let mut c = u32::MAX;
    for b in bytes {
        c = table[((c ^ *b as u32) & 255) as usize] ^ (c >> 8);
    }
    !c
}
fn xml_parse<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<T> {
    let s = std::str::from_utf8(body).map_err(|_| Error::new(libc::EINVAL, "XML must be UTF-8"))?;
    if s.contains("<!DOCTYPE") || s.contains("<!ENTITY") {
        return Err(Error::new(libc::EINVAL, "XML entities not allowed"));
    }
    quick_xml::de::from_str(s).map_err(|_| Error::new(libc::EINVAL, "malformed XML"))
}
fn split_path(path: &str) -> Result<(String, String)> {
    let path = decode(path)?;
    if !path.starts_with('/') || path.len() > 4096 {
        return Err(Error::new(libc::EINVAL, "invalid S3 path"));
    }
    let trimmed = &path[1..];
    if trimmed.is_empty() {
        return Ok((String::new(), String::new()));
    }
    let (bucket, key) = trimmed.split_once('/').unwrap_or((trimmed, ""));
    if bucket.is_empty()
        || bucket.len() > 63
        || !bucket
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
    {
        return Err(Error::new(libc::EINVAL, "invalid bucket name"));
    }
    if !key.is_empty() {
        validate_key(key)?;
    }
    Ok((bucket.into(), key.into()))
}
fn validate_key(key: &str) -> Result<()> {
    if key.is_empty()
        || key.len() > 1024
        || key.as_bytes().contains(&0)
        || key
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == ".." || part.len() > 255)
    {
        return Err(Error::new(
            libc::EINVAL,
            "key cannot map losslessly to POSIX path",
        ));
    }
    Ok(())
}
fn decode(s: &str) -> Result<String> {
    let mut bytes = Vec::with_capacity(s.len());
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            if i + 2 >= b.len() {
                return Err(Error::new(libc::EINVAL, "invalid URL encoding"));
            }
            let digits = std::str::from_utf8(&b[i + 1..i + 3])
                .map_err(|_| Error::new(libc::EINVAL, "invalid URL encoding"))?;
            bytes.push(
                u8::from_str_radix(digits, 16)
                    .map_err(|_| Error::new(libc::EINVAL, "invalid URL encoding"))?,
            );
            i += 3;
        } else {
            bytes.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(bytes).map_err(|_| Error::new(libc::EILSEQ, "key must be UTF-8"))
}
fn uri_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            out.push(b as char)
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}
fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}
fn number_param(
    q: &BTreeMap<String, String>,
    key: &str,
    default: usize,
    max: usize,
) -> Result<usize> {
    q.get(key)
        .map(|v| {
            v.parse::<usize>()
                .map_err(|_| Error::new(libc::EINVAL, "invalid numeric parameter"))
        })
        .transpose()
        .map(|v| v.unwrap_or(default).min(max))
}
fn parse_range(value: &str, size: u64) -> Result<(u64, u64)> {
    let invalid = || Error::new(libc::EINVAL, "invalid range");
    let value = value.strip_prefix("bytes=").ok_or_else(invalid)?;
    if value.contains(',') || size == 0 {
        return Err(invalid());
    }
    let (start, end) = value.split_once('-').ok_or_else(invalid)?;
    if start.is_empty() {
        let n = end.parse::<u64>().map_err(|_| invalid())?;
        if n == 0 {
            return Err(invalid());
        }
        let n = n.min(size);
        return Ok((size - n, n));
    }
    let start = start.parse::<u64>().map_err(|_| invalid())?;
    if start >= size {
        return Err(invalid());
    }
    let end = if end.is_empty() {
        size - 1
    } else {
        end.parse::<u64>().map_err(|_| invalid())?.min(size - 1)
    };
    if end < start {
        return Err(invalid());
    }
    Ok((start, end - start + 1))
}
fn error_code(errno: i32) -> (u16, &'static str) {
    match errno {
        libc::ENOENT => (404, "NoSuchKey"),
        libc::EIO => (503, "DataUnavailable"),
        libc::EHOSTUNREACH | libc::ETIMEDOUT => (503, "ServiceUnavailable"),
        libc::EACCES | libc::EPERM => (403, "AccessDenied"),
        libc::EEXIST => (409, "Conflict"),
        libc::ENOTEMPTY => (409, "BucketNotEmpty"),
        libc::ESTALE => (409, "ConditionalRequestConflict"),
        libc::EBADMSG => (400, "BadDigest"),
        libc::EINVAL | libc::EILSEQ | libc::ENAMETOOLONG => (400, "InvalidArgument"),
        libc::EOVERFLOW => (409, "DirectoryListingDisabled"),
        libc::ENOSYS | libc::EOPNOTSUPP => (501, "NotImplemented"),
        libc::ENOMEM | libc::EAGAIN | libc::ENOSPC | libc::EDQUOT => (503, "SlowDown"),
        _ => (500, "InternalError"),
    }
}
pub fn error_response(e: &Error) -> Response {
    let (status, code) = error_code(e.code);
    s3_error(status, code, &e.message)
}
fn s3_error(status: u16, code: &str, message: &str) -> Response {
    Response::new(
        status,
        "application/xml",
        format!(
            "<Error><Code>{code}</Code><Message>{}</Message></Error>",
            escape(message)
        ),
    )
}
fn iso_date(ns: u64) -> String {
    let s = ns / 1_000_000_000;
    let (y, m, d, h, min, sec) = date_parts(s);
    format!("{y:04}-{m:02}-{d:02}T{h:02}:{min:02}:{sec:02}.000Z")
}
fn http_date(ns: u64) -> String {
    let s = ns / 1_000_000_000;
    let (y, m, d, h, min, sec) = date_parts(s);
    let weekdays = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    let months = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    format!(
        "{}, {d:02} {} {y:04} {h:02}:{min:02}:{sec:02} GMT",
        weekdays[(s / 86400 % 7) as usize],
        months[(m - 1) as usize]
    )
}
fn date_parts(s: u64) -> (i64, i64, i64, u64, u64, u64) {
    let days = (s / 86400) as i64;
    let z = days + 719468;
    let era = z / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let mut y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    y += if m <= 2 { 1 } else { 0 };
    (y, m, d, s % 86400 / 3600, s % 3600 / 60, s % 60)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn range_boundaries() {
        assert_eq!(parse_range("bytes=1-3", 5).unwrap(), (1, 3));
        assert_eq!(parse_range("bytes=-2", 5).unwrap(), (3, 2));
        assert_eq!(parse_range("bytes=2-", 5).unwrap(), (2, 3));
        assert!(parse_range("bytes=5-", 5).is_err());
        assert!(parse_range("bytes=0-1,3-4", 5).is_err());
    }
    #[test]
    fn keys_are_not_silently_normalized() {
        for s in [
            "/bucket/a//b",
            "/bucket/a/../b",
            "/bucket/a%00b",
            "/bucket/a/",
        ] {
            assert!(split_path(s).is_err());
        }
        assert_eq!(split_path("/bucket/a%20b").unwrap().1, "a b");
    }
    #[test]
    fn dates_match_known_epoch() {
        assert_eq!(http_date(0), "Thu, 01 Jan 1970 00:00:00 GMT");
        assert_eq!(iso_date(951782400000000000), "2000-02-29T00:00:00.000Z");
    }
    #[test]
    fn complete_xml_parses_escaped_etag() {
        let c:Complete=xml_parse(br#"<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>&quot;abc&quot;</ETag></Part></CompleteMultipartUpload>"#).unwrap();
        assert_eq!(c.parts[0].etag, "\"abc\"");
    }
    #[test]
    fn standard_crc_vectors() {
        assert_eq!(crc(b"123456789", 0xedb88320), 0xcbf43926);
        assert_eq!(crc(b"123456789", 0x82f63b78), 0xe3069283);
    }
    struct Fixture {
        fs: Fs,
        root: std::path::PathBuf,
    }
    impl Fixture {
        fn new() -> Self {
            use dtfs_core::{
                model::Limits,
                storage::{Chunks, FileBackend},
            };
            use std::sync::Arc;
            let root = std::env::temp_dir().join(format!("dtfs-s3-test-{}", random_id()));
            let backend = Arc::new(FileBackend::new(root.join("objects")).unwrap());
            let chunks =
                Arc::new(Chunks::new(root.join("cache"), backend, 16 << 20, 64 << 20).unwrap());
            let fs = Fs::new(chunks, Limits::default()).unwrap();
            Self { fs, root }
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }
    #[test]
    fn reserved_csidata_root_is_not_an_s3_bucket() {
        let mut f = Fixture::new();
        let mut s = S3::new(16 << 20, 16, 8 << 20).unwrap();
        let id = Identity::root();
        let q = BTreeMap::new();
        let h = BTreeMap::new();
        f.fs.create("/.csidata", Kind::Dir, 0o700, &id, None)
            .unwrap();
        for method in ["PUT", "DELETE"] {
            match s.handle(&mut f.fs, method, "/.csidata", &q, &h, b"", &id) {
                Ok(_) => panic!("{method} /.csidata must be refused"),
                Err(e) => assert_eq!(e.code, libc::EPERM, "{method} /.csidata"),
            }
        }
        assert!(f.fs.resolve("/.csidata", &id).is_ok());
        // Ordinary buckets are unaffected.
        s.handle(&mut f.fs, "PUT", "/bucket", &q, &h, b"", &id)
            .unwrap();
        s.handle(&mut f.fs, "DELETE", "/bucket", &q, &h, b"", &id)
            .unwrap();
    }
    #[test]
    fn put_get_range_conditional_and_delete_are_real_fs_operations() {
        let mut f = Fixture::new();
        let mut s = S3::new(16 << 20, 16, 8 << 20).unwrap();
        let id = Identity::root();
        let q = BTreeMap::new();
        let h = BTreeMap::new();
        s.handle(&mut f.fs, "PUT", "/bucket", &q, &h, b"", &id)
            .unwrap();
        let put = s
            .handle(&mut f.fs, "PUT", "/bucket/key", &q, &h, b"abcdef", &id)
            .unwrap();
        assert_eq!(put.status, 200);
        let tag = put.headers["etag"].clone();
        let ranged = s
            .handle(
                &mut f.fs,
                "GET",
                "/bucket/key",
                &q,
                &BTreeMap::from([("range".into(), "bytes=1-3".into())]),
                b"",
                &id,
            )
            .unwrap();
        assert_eq!(ranged.status, 206);
        assert_eq!(ranged.body, b"bcd");
        assert_eq!(ranged.headers["content-range"], "bytes 1-3/6");
        let precondition = s
            .handle(
                &mut f.fs,
                "PUT",
                "/bucket/key",
                &q,
                &BTreeMap::from([("if-none-match".into(), tag)]),
                b"bad",
                &id,
            )
            .unwrap();
        assert_eq!(precondition.status, 412);
        assert_eq!(
            s.handle(&mut f.fs, "GET", "/bucket/key", &q, &h, b"", &id)
                .unwrap()
                .body,
            b"abcdef"
        );
        assert_eq!(
            s.handle(&mut f.fs, "DELETE", "/bucket/key", &q, &h, b"", &id)
                .unwrap()
                .status,
            204
        );
        assert_eq!(
            f.fs.resolve("/bucket/key", &id).unwrap_err().code,
            libc::ENOENT
        );
    }
    #[test]
    fn multipart_is_invisible_until_complete_and_failure_keeps_part() {
        let mut f = Fixture::new();
        let mut s = S3::new(32, 4, 1024).unwrap();
        let id = Identity::root();
        let q = BTreeMap::new();
        let h = BTreeMap::new();
        s.handle(&mut f.fs, "PUT", "/bucket", &q, &h, b"", &id)
            .unwrap();
        s.handle(
            &mut f.fs,
            "POST",
            "/bucket/key",
            &BTreeMap::from([("uploads".into(), "".into())]),
            &h,
            b"",
            &id,
        )
        .unwrap();
        let upload_id = s.uploads.keys().next().unwrap().clone();
        let part_q = BTreeMap::from([
            ("uploadId".into(), upload_id.clone()),
            ("partNumber".into(), "1".into()),
        ]);
        let part = s
            .handle(&mut f.fs, "PUT", "/bucket/key", &part_q, &h, b"abc", &id)
            .unwrap();
        assert_eq!(s.staged_bytes, 3);
        assert!(f.fs.resolve("/bucket/key", &id).is_err());
        let oversized = s
            .handle(&mut f.fs, "PUT", "/bucket/key", &part_q, &h, &[0; 33], &id)
            .unwrap();
        assert_eq!(oversized.status, 503);
        assert_eq!(s.staged_bytes, 3);
        let xml=format!("<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{}</ETag></Part></CompleteMultipartUpload>",escape(&part.headers["etag"]));
        let complete = s
            .handle(
                &mut f.fs,
                "POST",
                "/bucket/key",
                &BTreeMap::from([("uploadId".into(), upload_id)]),
                &h,
                xml.as_bytes(),
                &id,
            )
            .unwrap();
        assert_eq!(complete.status, 200);
        assert_eq!(s.staged_bytes, 0);
        assert_eq!(
            s.handle(&mut f.fs, "GET", "/bucket/key", &q, &h, b"", &id)
                .unwrap()
                .body,
            b"abc"
        );
    }
}
