//! Opt-in immutable extent readers. No namespace lookup, recovery or mutation.
use super::read_batch;
use dtfs_core::{
    budget::{Budget, Reservation},
    fs::{
        read_peer_extent_body, read_peer_page_batch, Fs, PeerReadBody, PeerReadExtent, PeerReadPlan,
    },
    model::{Identity, CHUNK},
    storage::Chunks,
    Error, Result,
};
use serde::{
    de::{value::MapAccessDeserializer, MapAccess, Visitor},
    Deserialize, Deserializer, Serialize,
};
use serde_json::{json, Value};
use std::{
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Instant,
};

pub const PATH: &str = "/api/v1/peer-read";
pub const BATCH_PATH: &str = "/api/v1/peer-read-batch";
pub const PLAN_BATCH_PATH: &str = "/api/v1/peer-read-plan-batch";
pub const CONTROL_BYTES: usize = 4096;
pub const BATCH_CONTROL_BYTES: usize = 16 * 1024;
// Framing, ingress and parsed JSON (including temporary decoded strings).
pub const DATA_CONTROL_RESERVATION_BYTES: u64 = 64 * 1024;
pub const PLAN_BATCH_MAX_HEADERS: usize = 128;
// Bounded HTTP headers and ingress, typed request decoding, and at most 32
// plans of two extents with two 64-byte digests each, plus the serialized reply.
pub const PLAN_BATCH_RESERVATION_BYTES: u64 = 256 * 1024;
// Output, immutable base/overlay reads, decode/cache-copy scratch and framing.
const EXTENT_DATA_SCRATCH: usize = 8 * CHUNK;
pub const RESERVATION_BYTES: u64 = EXTENT_DATA_SCRATCH as u64 + DATA_CONTROL_RESERVATION_BYTES;
// A sequential extent load needs scratch for a bounded backend object,
// verification and cache copies. Reserve the active item and frame separately.
const BATCH_DATA_SCRATCH: usize = 6 * CHUNK;
// Page-only batches fetch at most 4 KiB at a time. Keep headroom for the
// blocking S3 client's HTTP headers and connection buffers.
const PAGE_DATA_SCRATCH: usize = CHUNK;
const PAGE_BYTES: usize = 4096;
const MAX_SOCKET_PIN_BYTES: u64 = 16 * 1024 * 1024;
const MAX_PLAN_ITEM_BYTES: usize = 16 * 1024;

#[derive(Clone, Copy, Default)]
pub struct Roles {
    pub plans: bool,
    pub data_only: bool,
}
impl Roles {
    pub fn validate(
        self,
        native: bool,
        web: bool,
        write_wait: u64,
        explicit_backend: bool,
    ) -> Result<()> {
        if self.plans && self.data_only {
            return Err(Error::new(
                libc::EINVAL,
                "peer_read_plans and peer_data_only are mutually exclusive",
            ));
        }
        if (self.plans || self.data_only) && !explicit_backend {
            return Err(Error::new(
                libc::EINVAL,
                "peer roles require exactly one explicit shared backend",
            ));
        }
        if self.data_only && (native || web || write_wait != 0) {
            return Err(Error::new(libc::EINVAL, "peer-only requires exactly one explicit backend and forbids native/web/write lanes"));
        }
        Ok(())
    }
    pub fn route(self, method: &str, path: &str) -> Result<()> {
        if self.data_only
            && !matches!(
                (method, path),
                ("GET", "/healthz" | "/metrics") | ("POST", "/api/v1/rpc" | PATH | BATCH_PATH)
            )
        {
            return Err(Error::new(libc::EROFS, "peer-only route is disabled"));
        }
        Ok(())
    }
}

pub struct BatchReply {
    pub body: Vec<u8>,
    pub payload_bytes: usize,
    pub failures: u64,
    _reservation: Reservation,
}

pub struct SingleReply {
    body: PeerReadBody,
    _reservation: Reservation,
    _socket_pin: Option<Reservation>,
}

impl AsRef<[u8]> for SingleReply {
    fn as_ref(&self) -> &[u8] {
        self.body.as_ref()
    }
}

pub struct Peer {
    pub roles: Roles,
    pub chunks: Arc<Chunks>,
    socket_pins: Arc<Budget>,
    requests: AtomicU64,
    bytes: AtomicU64,
    errors: AtomicU64,
    shared_replies: AtomicU64,
    pin_fallbacks: AtomicU64,
    plans: AtomicU64,
    hits: AtomicU64,
    fallbacks: AtomicU64,
    plan_batches: AtomicU64,
    read_batches: AtomicU64,
    read_batch_items: AtomicU64,
}
impl Peer {
    pub fn new(roles: Roles, chunks: Arc<Chunks>) -> Self {
        Self {
            roles,
            chunks,
            socket_pins: Budget::new(0),
            requests: AtomicU64::new(0),
            bytes: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            shared_replies: AtomicU64::new(0),
            pin_fallbacks: AtomicU64::new(0),
            plans: AtomicU64::new(0),
            hits: AtomicU64::new(0),
            fallbacks: AtomicU64::new(0),
            plan_batches: AtomicU64::new(0),
            read_batches: AtomicU64::new(0),
            read_batch_items: AtomicU64::new(0),
        }
    }

    pub fn with_socket_pin_budget(mut self, hot_bytes: u64) -> Self {
        self.socket_pins = Budget::new((hot_bytes / 4).min(MAX_SOCKET_PIN_BYTES));
        self
    }

    pub fn read(
        &self,
        body: &[u8],
        identity: &Identity,
        budget: &Arc<Budget>,
    ) -> Result<SingleReply> {
        root(identity)?;
        if !self.roles.data_only {
            return Err(Error::new(
                libc::EOPNOTSUPP,
                "peer data service is disabled",
            ));
        }
        self.requests.fetch_add(1, Ordering::Relaxed);
        let result = (|| {
            if body.len() > CONTROL_BYTES {
                return Err(Error::new(
                    libc::EFBIG,
                    "peer extent control body exceeds bound",
                ));
            }
            let extent: PeerReadExtent = serde_json::from_slice(body)
                .map_err(|_| Error::new(libc::EINVAL, "invalid peer extent JSON"))?;
            let scratch = if extent.page.is_some() {
                PAGE_DATA_SCRATCH + PAGE_BYTES
            } else {
                EXTENT_DATA_SCRATCH
            };
            let reservation = budget.reserve(scratch as u64)?;
            let body = read_peer_extent_body(&self.chunks, &extent)?;
            // A short response may hold an entire cache allocation. The
            // original scratch covers the transient view and any fallback copy.
            let (body, socket_pin) = match &body {
                PeerReadBody::Shared(slice) => {
                    match self.socket_pins.reserve(slice.backing_capacity() as u64) {
                        Ok(pin) => {
                            self.shared_replies.fetch_add(1, Ordering::Relaxed);
                            (body, Some(pin))
                        }
                        Err(_) => {
                            let body = body.into_vec()?;
                            self.pin_fallbacks.fetch_add(1, Ordering::Relaxed);
                            (PeerReadBody::Owned(body), None)
                        }
                    }
                }
                PeerReadBody::Owned(_) => (body, None),
            };
            Ok(SingleReply {
                body,
                _reservation: reservation,
                _socket_pin: socket_pin,
            })
        })();
        match &result {
            Ok(_) => {}
            Err(_) => {
                self.errors.fetch_add(1, Ordering::Relaxed);
            }
        }
        result
    }
    pub fn read_batch(
        &self,
        body: &[u8],
        identity: &Identity,
        budget: &Arc<Budget>,
        deadline: Instant,
    ) -> Result<BatchReply> {
        root(identity)?;
        if !self.roles.data_only {
            return Err(Error::new(
                libc::EOPNOTSUPP,
                "peer data service is disabled",
            ));
        }
        if body.len() > BATCH_CONTROL_BYTES {
            return Err(Error::new(
                libc::EFBIG,
                "peer read batch control body exceeds bound",
            ));
        }
        let extents: Vec<PeerReadExtent> = serde_json::from_slice(body)
            .map_err(|_| Error::new(libc::EINVAL, "invalid peer read batch JSON"))?;
        check_item_count(extents.len())?;
        let mut payload_bound = 0;
        let mut largest_item = 0;
        for extent in &extents {
            payload_bound = add_batch_bytes(payload_bound, extent.size)?;
            largest_item = largest_item.max(extent.size);
        }
        let framing_bytes = read_batch::MAGIC.len() + extents.len() * read_batch::REPLY_RECORD;
        let only_pages = extents.iter().all(|extent| extent.page.is_some());
        let scratch = if only_pages {
            PAGE_DATA_SCRATCH
        } else {
            BATCH_DATA_SCRATCH
        };
        let reservation = budget.reserve((scratch + payload_bound + largest_item) as u64)?;
        let mut reply = Vec::new();
        reply
            .try_reserve_exact(framing_bytes + payload_bound)
            .map_err(|_| Error::new(libc::ENOMEM, "peer read batch reply"))?;
        reply.extend_from_slice(read_batch::MAGIC);
        self.read_batches.fetch_add(1, Ordering::Relaxed);
        self.read_batch_items
            .fetch_add(extents.len() as u64, Ordering::Relaxed);
        let mut failures = 0;
        if only_pages {
            for result in read_peer_page_batch(&self.chunks, &extents, deadline)? {
                failures += u64::from(read_batch::append_reply_item(&mut reply, result));
            }
        } else {
            for extent in &extents {
                let result = if Instant::now() < deadline {
                    read_peer_extent_body(&self.chunks, extent)
                } else {
                    Err(Error::new(
                        libc::ETIMEDOUT,
                        "peer read batch deadline exceeded",
                    ))
                };
                failures += u64::from(read_batch::append_reply_item(&mut reply, result));
            }
        }
        Ok(BatchReply {
            payload_bytes: reply.len() - framing_bytes,
            body: reply,
            failures,
            _reservation: reservation,
        })
    }
    pub fn served(&self, size: usize) {
        self.bytes.fetch_add(size as u64, Ordering::Relaxed);
    }
    pub fn response_failed(&self) {
        self.errors.fetch_add(1, Ordering::Relaxed);
    }
    pub fn plan(&self, fs: &Fs, args: &Value, identity: &Identity) -> Result<Value> {
        self.authorize_plans(identity)?;
        let request = PlanRequest::parse(args)?;
        self.plans.fetch_add(1, Ordering::Relaxed);
        let plan = request.plan(fs, identity)?;
        if plan.is_some() {
            self.hits.fetch_add(1, Ordering::Relaxed);
        } else {
            self.fallbacks.fetch_add(1, Ordering::Relaxed);
        }
        serde_json::to_value(plan).map_err(Into::into)
    }
    pub fn plan_batch_body(
        &self,
        fs: &super::FsCell,
        body: &[u8],
        identity: &Identity,
    ) -> Result<Vec<PlanReply>> {
        self.authorize_plans(identity)?;
        if body.len() > BATCH_CONTROL_BYTES {
            return Err(Error::new(
                libc::EFBIG,
                "peer read plan batch control body exceeds bound",
            ));
        }
        let mut decoder = serde_json::Deserializer::from_slice(body);
        let envelope: PlanBatchEnvelope = deserialize_object(&mut decoder)
            .and_then(|envelope| decoder.end().map(|()| envelope))
            .map_err(|_| Error::new(libc::EINVAL, "invalid peer read plan batch RPC envelope"))?;
        if envelope.op != "read_plan_batch" {
            return Err(Error::new(
                libc::EINVAL,
                "peer plan batch route requires read_plan_batch",
            ));
        }
        let requests = envelope.args.reads;
        check_item_count(requests.len())?;
        let mut bytes = 0;
        for request in &requests {
            if request.size > MAX_PLAN_ITEM_BYTES {
                return Err(Error::new(
                    libc::EFBIG,
                    "peer read plan batch item exceeds bound",
                ));
            }
            bytes = add_batch_bytes(bytes, request.size)?;
        }
        let mut results = Vec::new();
        results
            .try_reserve_exact(requests.len())
            .map_err(|_| Error::new(libc::ENOMEM, "peer read plan batch replies"))?;
        let fs = fs.lock()?;
        self.plan_batches.fetch_add(1, Ordering::Relaxed);
        for request in requests {
            let reply = match request.plan(&fs, identity) {
                Ok(plan) => PlanReply { errno: 0, plan },
                Err(error) => PlanReply {
                    errno: read_batch::wire_errno(&error),
                    plan: None,
                },
            };
            results.push(reply);
        }
        Ok(results)
    }
    fn authorize_plans(&self, identity: &Identity) -> Result<()> {
        root(identity)?;
        if !self.roles.plans || self.roles.data_only {
            return Err(Error::new(libc::EOPNOTSUPP, "peer read plans are disabled"));
        }
        Ok(())
    }
    pub fn handshake(&self, op: &str, identity: &Identity) -> Result<Value> {
        root(identity)?;
        match op {
            "whoami" => Ok(json!({"uid":identity.uid,"gid":identity.gid})),
            "status" => Ok(
                json!({"backend":self.chunks.backend().name(),"metadata_authority":"none","peer_read_plans":false,"peer_read_batch":true,"peer_page_reads":true,"peer_data_only":true,"hot_bytes":self.chunks.hot_used(),"disk_bytes":self.chunks.disk_used()}),
            ),
            _ => Err(Error::new(
                libc::EROFS,
                "peer-only permits status and whoami RPCs only",
            )),
        }
    }
    pub fn metrics(&self, output: &mut String) {
        use std::fmt::Write;
        let _ = writeln!(output, "dtfs_peer_data_only {}\ndtfs_peer_read_plans {}\ndtfs_peer_read_requests_total {}\ndtfs_peer_read_bytes_total {}\ndtfs_peer_read_errors_total {}\ndtfs_peer_read_plan_requests_total {}\ndtfs_peer_read_plan_hits_total {}\ndtfs_peer_read_plan_fallbacks_total {}",
            u8::from(self.roles.data_only),u8::from(self.roles.plans),self.requests.load(Ordering::Relaxed),self.bytes.load(Ordering::Relaxed),self.errors.load(Ordering::Relaxed),self.plans.load(Ordering::Relaxed),self.hits.load(Ordering::Relaxed),self.fallbacks.load(Ordering::Relaxed));
        let _ = writeln!(output, "dtfs_peer_read_plan_batches_total {}\ndtfs_peer_read_batches_total {}\ndtfs_peer_read_batch_items_total {}",
            self.plan_batches.load(Ordering::Relaxed), self.read_batches.load(Ordering::Relaxed), self.read_batch_items.load(Ordering::Relaxed));
        let _ = writeln!(
            output,
            "dtfs_peer_read_shared_replies_total {}\ndtfs_peer_read_pin_fallback_total {}",
            self.shared_replies.load(Ordering::Relaxed),
            self.pin_fallbacks.load(Ordering::Relaxed)
        );
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PlanRequest {
    ino: u64,
    offset: u64,
    size: usize,
    #[serde(default)]
    fh: Option<u64>,
    #[serde(default)]
    pages: bool,
}
impl PlanRequest {
    fn parse(args: &Value) -> Result<Self> {
        Self::deserialize(args)
            .map_err(|_| Error::new(libc::EINVAL, "invalid peer read plan arguments"))
    }
    fn plan(&self, fs: &Fs, identity: &Identity) -> Result<Option<PeerReadPlan>> {
        fs.plan_peer_read_with_pages(
            self.ino,
            self.offset,
            self.size,
            identity,
            self.fh.filter(|value| *value != 0),
            self.pages,
        )
    }
}

#[derive(Serialize)]
pub struct PlanReply {
    errno: u32,
    plan: Option<PeerReadPlan>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PlanBatchEnvelope {
    op: String,
    #[serde(deserialize_with = "deserialize_object")]
    args: PlanBatchArgs,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PlanBatchArgs {
    reads: Vec<PlanRequest>,
}

// Require named JSON object fields while deserializing without a Value tree.
fn deserialize_object<'de, D, T>(decoder: D) -> std::result::Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct Object<T>(std::marker::PhantomData<T>);
    impl<'de, T: Deserialize<'de>> Visitor<'de> for Object<T> {
        type Value = T;

        fn expecting(&self, fmt: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            fmt.write_str("a JSON object")
        }

        fn visit_map<A: MapAccess<'de>>(self, map: A) -> std::result::Result<T, A::Error> {
            T::deserialize(MapAccessDeserializer::new(map))
        }
    }
    decoder.deserialize_map(Object(std::marker::PhantomData))
}

fn check_item_count(count: usize) -> Result<()> {
    if count == 0 {
        return Err(Error::new(libc::EINVAL, "peer read batch is empty"));
    }
    if count > read_batch::MAX_ITEMS {
        return Err(Error::new(
            libc::EFBIG,
            "peer read batch item count exceeds bound",
        ));
    }
    Ok(())
}

fn add_batch_bytes(total: usize, size: usize) -> Result<usize> {
    total
        .checked_add(size)
        .filter(|total| *total <= CHUNK)
        .ok_or_else(|| Error::new(libc::EFBIG, "peer read batch payload exceeds bound"))
}

fn root(id: &Identity) -> Result<()> {
    if id.uid != 0 {
        return Err(Error::new(
            libc::EACCES,
            "peer reads require an existing root identity",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use dtfs_core::{
        model::{Kind, Limits},
        storage::{digest, FileBackend},
    };
    use std::{path::PathBuf, time::Duration};

    struct Directory(PathBuf);
    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn fixture(roles: Roles) -> (Directory, Peer, Fs) {
        let root = Directory(
            std::env::temp_dir().join(format!("dtfs-peer-batch-{}", rand::random::<u64>())),
        );
        std::fs::create_dir(&root.0).unwrap();
        let limits = Limits::default();
        let backend = Arc::new(FileBackend::new(root.0.join("objects")).unwrap());
        let chunks = Arc::new(
            Chunks::new(
                root.0.join("cache"),
                backend,
                limits.hot_bytes,
                limits.disk_bytes,
            )
            .unwrap(),
        );
        let fs = Fs::new(chunks.clone(), limits).unwrap();
        (root, Peer::new(roles, chunks), fs)
    }

    fn unprivileged() -> Identity {
        Identity {
            uid: 1000,
            gid: 1000,
            groups: vec![],
        }
    }

    #[test]
    fn roles_are_explicit_exclusive_and_read_only() {
        assert!(Roles::default().validate(true, true, 20000, true).is_ok());
        assert!(Roles {
            plans: true,
            data_only: true
        }
        .validate(false, false, 0, true)
        .is_err());
        assert!(Roles {
            plans: true,
            data_only: false
        }
        .validate(false, false, 0, false)
        .is_err());
        let peer = Roles {
            plans: false,
            data_only: true,
        };
        assert!(peer.validate(false, false, 0, true).is_ok());
        for (native, web, wait, backend) in [
            (true, false, 0, true),
            (false, true, 0, true),
            (false, false, 1, true),
            (false, false, 0, false),
        ] {
            assert!(peer.validate(native, web, wait, backend).is_err());
        }
        for (method, path) in [
            ("PUT", "/bucket/object"),
            ("POST", "/api/v1/session"),
            ("POST", "/api/v1/data"),
            ("POST", PLAN_BATCH_PATH),
            ("GET", BATCH_PATH),
            ("GET", "/api/v1/download?ticket=x"),
            ("GET", "/"),
            ("DELETE", "/metrics"),
        ] {
            assert!(peer.route(method, path).is_err());
        }
        for (method, path) in [
            ("GET", "/healthz"),
            ("GET", "/metrics"),
            ("POST", PATH),
            ("POST", BATCH_PATH),
            ("POST", "/api/v1/rpc"),
        ] {
            assert!(peer.route(method, path).is_ok());
        }
    }
    #[test]
    fn root_and_exact_plan_fields_are_required() {
        assert!(root(&Identity::root()).is_ok());
        assert!(root(&unprivileged()).is_err());
        assert!(
            serde_json::from_value::<PlanRequest>(json!({"ino":2,"offset":0,"size":4096})).is_ok()
        );
        for value in [
            json!({"ino":2,"offset":-1,"size":4096}),
            json!({"ino":2,"offset":0,"size":4096,"path":"/"}),
            json!({"offset":0,"size":4096}),
            json!({"ino":2,"offset":0,"size":4096,"fh":"bad"}),
        ] {
            assert!(serde_json::from_value::<PlanRequest>(value).is_err());
        }
    }

    #[test]
    fn plan_batch_keeps_independent_errors_and_dirty_fallbacks_in_order() {
        let (_dir, peer, mut fs) = fixture(Roles {
            plans: true,
            data_only: false,
        });
        let root = Identity::root();
        let ino = fs
            .create("/hole", Kind::File, 0o644, &root, None)
            .unwrap()
            .ino;
        let dirty = fs
            .create("/dirty", Kind::File, 0o644, &root, None)
            .unwrap()
            .ino;
        fs.truncate(ino, 4, &root).unwrap();
        fs.write(dirty, 0, b"data", &root, None).unwrap();
        let fh = fs.open(ino, libc::O_RDONLY, &root).unwrap();
        let fs = crate::FsCell::new(fs);
        let run = |args: Value| {
            let body = serde_json::to_vec(&json!({"op":"read_plan_batch","args":args})).unwrap();
            peer.plan_batch_body(&fs, &body, &root)
        };
        let args = json!({"reads":[
            {"ino":ino,"offset":1,"size":2,"fh":fh},
            {"ino":dirty,"offset":0,"size":1,"fh":fh},
            {"ino":u64::MAX,"offset":0,"size":1},
            {"ino":dirty,"offset":0,"size":1},
            {"ino":ino,"offset":4,"size":1,"fh":0}
        ]});
        assert_eq!(
            serde_json::to_value(run(args).unwrap()).unwrap(),
            json!([
                {"errno":0,"plan":{"size":2,"extents":[
                    {"offset":1,"size":2,"extent_size":4,"base":null,"overlay":null}
                ]}},
                {"errno":libc::EBADF,"plan":null},
                {"errno":libc::ENOENT,"plan":null},
                {"errno":0,"plan":null},
                {"errno":0,"plan":{"size":0,"extents":[]}}
            ])
        );
        assert_eq!(peer.plan_batches.load(Ordering::Relaxed), 1);
        assert_eq!(peer.plans.load(Ordering::Relaxed), 0);
        let read = json!({"ino":ino,"offset":0,"size":MAX_PLAN_ITEM_BYTES});
        assert_eq!(
            run(json!({"reads":vec![read.clone();read_batch::MAX_ITEMS]}))
                .unwrap()
                .len(),
            read_batch::MAX_ITEMS
        );
        for invalid in [
            json!({"reads":[]}),
            json!({"reads":[read.clone()],"extra":false}),
            json!({"reads":[{"ino":ino,"offset":0,"size":1,"path":"/hole"}]}),
        ] {
            assert!(run(invalid).is_err_and(|e| e.code == libc::EINVAL));
        }
        for oversized in [
            json!({"reads":vec![read;read_batch::MAX_ITEMS+1]}),
            json!({"reads":[{"ino":ino,"offset":0,"size":MAX_PLAN_ITEM_BYTES+1}]}),
        ] {
            assert!(run(oversized).is_err_and(|e| e.code == libc::EFBIG));
        }
        assert_eq!(peer.plan_batches.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn plan_batch_body_accepts_only_the_bounded_batch_envelope() {
        let (_dir, peer, fs) = fixture(Roles {
            plans: true,
            data_only: false,
        });
        let fs = crate::FsCell::new(fs);
        let root = Identity::root();
        let body = br#"{"op":"read_plan_batch","args":{"reads":[{"ino":7,"offset":0,"size":1}]}}"#;
        let reply = peer.plan_batch_body(&fs, body, &root).unwrap();
        assert_eq!(
            serde_json::to_value(reply).unwrap(),
            json!([{"errno":libc::ENOENT,"plan":null}])
        );
        for invalid in [
            &br#"{"op":"read_plan","args":{"reads":[{"ino":7,"offset":0,"size":1}]}}"#[..],
            &br#"{"op":{"read_plan_batch":null},"args":{"reads":[{"ino":7,"offset":0,"size":1}]}}"#
                [..],
            &br#"{"op":"read_plan_batch","args":[[{"ino":7,"offset":0,"size":1}]]}"#[..],
            &br#"["read_plan_batch",{"reads":[{"ino":7,"offset":0,"size":1}]}]"#[..],
            &body[..body.len() - 1],
        ] {
            assert!(peer
                .plan_batch_body(&fs, invalid, &root)
                .is_err_and(|error| error.code == libc::EINVAL));
        }
        let mut padded = body.to_vec();
        padded.resize(BATCH_CONTROL_BYTES, b' ');
        assert!(peer.plan_batch_body(&fs, &padded, &root).is_ok());
        padded.push(b' ');
        assert!(peer
            .plan_batch_body(&fs, &padded, &root)
            .is_err_and(|error| error.code == libc::EFBIG));
        assert!(peer
            .plan_batch_body(&fs, body, &unprivileged())
            .is_err_and(|error| error.code == libc::EACCES));
        let disabled = Peer::new(Roles::default(), peer.chunks.clone());
        assert!(disabled
            .plan_batch_body(&fs, body, &root)
            .is_err_and(|error| error.code == libc::EOPNOTSUPP));
        assert_eq!(peer.plan_batches.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn peer_batch_is_bounded_and_frames_independent_results() {
        let (_dir, peer, _fs) = fixture(Roles {
            plans: false,
            data_only: true,
        });
        let root = Identity::root();
        let budget = Budget::new(RESERVATION_BYTES);
        let deadline = Instant::now() + Duration::from_secs(10);
        let hash = digest(b"abcd");
        peer.chunks
            .backend()
            .put(&format!("chunks/{hash}"), b"abcd")
            .unwrap();
        let extent = |offset, size, base| PeerReadExtent {
            offset,
            size,
            extent_size: 4,
            base,
            overlay: None,
            page: None,
        };
        let body = serde_json::to_vec(&[
            extent(1, 2, Some(hash)),
            extent(0, 1, Some("0".repeat(64))),
            extent(4, 1, None),
            extent(0, 2, None),
        ])
        .unwrap();
        let reply = peer.read_batch(&body, &root, &budget, deadline).unwrap();
        let mut expected = read_batch::MAGIC.to_vec();
        for (errno, bytes) in [
            (0, &b"bc"[..]),
            (libc::EIO, &[][..]),
            (libc::EINVAL, &[][..]),
            (0, &b"\0\0"[..]),
        ] {
            expected.extend_from_slice(&(errno as u32).to_le_bytes());
            expected.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
            expected.extend_from_slice(bytes);
        }
        assert_eq!(reply.body, expected);
        assert_eq!(reply.payload_bytes, 4);
        assert_eq!(reply.failures, 2);
        assert_eq!(budget.used(), (BATCH_DATA_SCRATCH + 6 + 2) as u64);
        drop(reply);
        assert_eq!(budget.used(), 0);

        assert!(peer
            .read_batch(&body, &unprivileged(), &budget, deadline)
            .is_err_and(|e| e.code == libc::EACCES));
        let disabled = Peer::new(Roles::default(), peer.chunks.clone());
        assert!(disabled
            .read_batch(&body, &root, &budget, deadline)
            .is_err_and(|e| e.code == libc::EOPNOTSUPP));
        assert!(peer
            .read_batch(&body, &root, &Budget::new(1), deadline)
            .is_err_and(|e| e.code == libc::ENOMEM));
        for invalid in [b"[]".as_slice(), b"[{}]", b"{}"] {
            assert!(peer
                .read_batch(invalid, &root, &budget, deadline)
                .is_err_and(|e| e.code == libc::EINVAL));
        }
        for oversized in [
            vec![b' '; BATCH_CONTROL_BYTES + 1],
            serde_json::to_vec(&vec![extent(0, 1, None); read_batch::MAX_ITEMS + 1]).unwrap(),
            serde_json::to_vec(&[extent(0, CHUNK, None), extent(0, 1, None)]).unwrap(),
            serde_json::to_vec(&[extent(0, usize::MAX, None)]).unwrap(),
        ] {
            assert!(peer
                .read_batch(&oversized, &root, &budget, deadline)
                .is_err_and(|e| e.code == libc::EFBIG));
        }
        assert_eq!(peer.read_batches.load(Ordering::Relaxed), 1);
        assert_eq!(peer.read_batch_items.load(Ordering::Relaxed), 4);
        assert_eq!(peer.requests.load(Ordering::Relaxed), 0);
        let expired = peer
            .read_batch(&body, &root, &budget, Instant::now())
            .unwrap();
        assert_eq!(expired.payload_bytes, 0);
        assert_eq!(expired.failures, 4);
        for item in expired.body[read_batch::MAGIC.len()..].chunks_exact(read_batch::REPLY_RECORD) {
            assert_eq!(item[..4], (libc::ETIMEDOUT as u32).to_le_bytes());
            assert_eq!(item[4..], [0; 4]);
        }
    }

    #[test]
    fn single_reply_charges_backing_until_drop_and_copies_when_pins_are_full() {
        let (_dir, peer, _fs) = fixture(Roles {
            plans: false,
            data_only: true,
        });
        let peer = peer.with_socket_pin_budget(4 * CHUNK as u64);
        assert_eq!(peer.socket_pins.limit(), CHUNK as u64);
        let budget = Budget::new(2 * RESERVATION_BYTES);
        let root = Identity::root();
        let mut chunk = vec![0x57; CHUNK];
        chunk[1] = 0x68;
        let warm = PeerReadExtent {
            offset: 1,
            size: 2,
            extent_size: CHUNK,
            base: Some(peer.chunks.put(&chunk).unwrap()),
            overlay: None,
            page: None,
        };
        let read = |extent: &PeerReadExtent| {
            let body = serde_json::to_vec(extent).unwrap();
            peer.read(&body, &root, &budget).unwrap()
        };
        let held = read(&warm);
        assert!(matches!(&held.body, PeerReadBody::Shared(_)));
        assert_eq!(held.as_ref(), &chunk[1..3]);
        assert_eq!(peer.socket_pins.used(), CHUNK as u64);
        assert_eq!(budget.used(), EXTENT_DATA_SCRATCH as u64);

        let hash = digest(b"abcd");
        peer.chunks
            .backend()
            .put(&format!("chunks/{hash}"), b"abcd")
            .unwrap();
        let mut cold = PeerReadExtent {
            offset: 1,
            size: 2,
            extent_size: 6,
            base: Some(hash),
            overlay: None,
            page: None,
        };
        let copied = read(&cold);
        assert!(matches!(&copied.body, PeerReadBody::Owned(_)));
        assert_eq!(copied.as_ref(), b"bc");
        assert_eq!(peer.socket_pins.used(), CHUNK as u64);
        assert_eq!(budget.used(), 2 * EXTENT_DATA_SCRATCH as u64);
        assert_eq!(peer.pin_fallbacks.load(Ordering::Relaxed), 1);
        drop(copied);

        cold.size = 5;
        let sparse = read(&cold);
        assert!(matches!(&sparse.body, PeerReadBody::Owned(_)));
        assert_eq!(sparse.as_ref(), b"bcd\0\0");
        assert_eq!(peer.pin_fallbacks.load(Ordering::Relaxed), 1);
        drop(sparse);

        drop(held);
        assert_eq!(peer.socket_pins.used(), 0);
        assert_eq!(budget.used(), 0);
        let released = read(&warm);
        assert!(matches!(&released.body, PeerReadBody::Shared(_)));
        assert_eq!(peer.shared_replies.load(Ordering::Relaxed), 2);
        drop(released);
        assert_eq!(peer.socket_pins.used(), 0);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn page_only_batch_uses_the_smaller_bounded_workspace() {
        use dtfs_core::fs::PeerReadPage;
        let (_dir, peer, _fs) = fixture(Roles {
            plans: false,
            data_only: true,
        });
        let root = Identity::root();
        let page = [0x57; 4096];
        let hash = digest(&page);
        peer.chunks
            .backend()
            .put(&format!("chunks/{hash}"), &page)
            .unwrap();
        let mut extent = PeerReadExtent {
            offset: 4100,
            size: 128,
            extent_size: CHUNK,
            base: Some(hash),
            overlay: None,
            page: Some(PeerReadPage {
                pack: None,
                offset: 0,
            }),
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        let limit = (PAGE_DATA_SCRATCH + extent.size * 2) as u64;
        let budget = Budget::new(limit);
        let body = serde_json::to_vec(&[&extent]).unwrap();
        let reply = peer.read_batch(&body, &root, &budget, deadline).unwrap();
        assert_eq!(reply.payload_bytes, 128);
        assert_eq!(reply.failures, 0);
        assert_eq!(&reply.body[16..], &page[4..132]);
        assert_eq!(budget.used(), limit);
        drop(reply);
        assert_eq!(budget.used(), 0);
        let single = serde_json::to_vec(&extent).unwrap();
        let single_budget = Budget::new((PAGE_DATA_SCRATCH + PAGE_BYTES) as u64);
        let reply = peer.read(&single, &root, &single_budget).unwrap();
        assert_eq!(reply.as_ref(), &page[4..132]);
        assert_eq!(single_budget.used(), single_budget.limit());
        drop(reply);
        assert_eq!(single_budget.used(), 0);
        let mut crossing = extent.clone();
        crossing.offset = 4095;
        let body = serde_json::to_vec(&[&extent, &crossing]).unwrap();
        let mixed_budget = Budget::new((PAGE_DATA_SCRATCH + 384) as u64);
        let mixed = peer
            .read_batch(&body, &root, &mixed_budget, deadline)
            .unwrap();
        assert_eq!(mixed.payload_bytes, 128);
        assert_eq!(mixed.failures, 1);
        assert_eq!(&mixed.body[144..148], &(libc::EINVAL as u32).to_le_bytes());
        extent.page = None;
        let legacy = serde_json::to_vec(&[extent]).unwrap();
        assert!(peer
            .read_batch(&legacy, &root, &budget, deadline)
            .is_err_and(|error| error.code == libc::ENOMEM));
    }
}
