# DTFS kernel-side FS core and DTF1 service (`dtfs_srv.ko`)

C kernel implementation of the DTFS server data plane and filesystem core
(UC-031 A23).  Namespace, metadata, file data, handles, mounts, claims and
budgets are served directly from kernel threads; the Rust `dtfs-server` keeps
only the control plane.  The DTF1 wire format is frozen in `../WIRE.md` and
shared through `../dtf1_proto.h`.

## M1 scope (namespace, metadata, handshake)

- In-memory single-node namespace (root ino 1, sorted directory entries).
- Every DTF1 opcode has a real handler: AUTH, GETATTR, LOOKUP, LOOKUP_OPEN(36),
  READDIR, CREATE, MKDIR, MKNOD(26), OPEN, CLOSE, READ, WRITE, SETATTR,
  UNLINK, RMDIR, RENAME, LINK, SYMLINK, READLINK, FSYNC, STATFS,
  XATTR_GET/SET/LIST/REMOVE (20-23), FALLOC(24), LSEEK(25), HEARTBEAT,
  ENDMOUNT, TMPFILE(29), CREATE_OPEN(30), READ_BATCH(31), WRITE_BATCH(32),
  CLAIM(33), CAPS(34), META_BATCH(35), CLONE(38), READDIR_COOKIE(39),
  LOOKUP_BATCH(40), USAGE(43), MOUNT_PREFETCH(44) and SNAPSHOT(45).
- Batch semantics: READ_BATCH and WRITE_BATCH are not optional in practice.
  The frozen client always merges concurrent page faults into READ_BATCH and
  disjoint 4K writeback runs into WRITE_BATCH, neither gated on a CAPS bit.
  META_BATCH(35) is a bounded ordered metadata batch (<=32 items x 56-byte
  records, layout frozen in `dtf1_meta.rs`); the client merges per-op CLOSE
  storms (dpkg-class workloads) into it only when the server grants CAPS
  bit3.  The CAPS reply grants BATCH(bit2) | META_BATCH(bit3) |
  LOOKUP_OPEN(bit4) | CLONE(bit5); the data channel (bit0), pipelining (bit1)
  and their zero-copy paths stay off.
- xattr storage is real: per-inode name/value list, budget-charged,
  SET/GET/LIST/REMOVE with XATTR_CREATE/XATTR_REPLACE conflict semantics and
  XATTR_NAME_MAX/XATTR_SIZE_MAX bounds.  The create path's default-ACL probe
  reads ENODATA/empty-list as before, which is what lets overlayfs and the
  capability LSM proceed.
- mknod(26) creates regular/FIFO/socket/char/block inodes; char/block carry
  the device number (overlayfs whiteouts need `mknod c 0 0`).
- Zombie grace: an inode that loses its last name but is still referenced
  stays answerable by `OPEN(ino)` for `zombie_grace_ms` (default 120000 ms,
  `0` disables) instead of being reaped immediately.  This is the
  overlayfs/dpkg contract: a late CLOSE or open-by-handle after unlink must
  not turn into ENOENT.  Past the grace the inode is reaped once refcount
  drops to the table's own reference.
- Budget accounting: pages, inodes, names, handles, xattrs and chunks are
  charged against `max_bytes`; over-budget admission returns `EBUSY`
  (retryable), never `ENOSPC`.  Namespace-path call sites (under `ns_lock`)
  wait `pressure_wait_ms` (default 500 ms) and fail fast so waiters cannot
  queue behind the lock; the chunk store (per-inode lock only) waits
  `chunk_wait_ms` (default 30000 ms) for a budget release before answering
  EBUSY.  STATFS does **not** expose the admission budget: it advertises
  `statfs_bytes` (default 1 PiB = 1024 TiB, so `df /work` shows 1024T) while
  reporting the truthful `used` and an advisory inode space (`files` = 2^48)
  with the true live inode count — DTFS is a distributed filesystem and does
  not constrain the client's capacity view (user ruling 2026-11-16).
  `chunk_bytes`/`chunk_count` (unique content) and `zombies_live` are
  exported in /proc stats and appended to GET_STATS.
- Mount leases (120 s, HEARTBEAT), claim registry with exclusive `EBUSY`,
  tombstones for expired mounts.
- Control channel (M2/M5 skeleton): generic netlink family `dtfs_srv`
  (admin-only START/STOP/SET_CONFIG/GET_INFO/GET_STATS/EVENTS) layered over
  the module parameters, plus the record-framed `/dev/dtfs_srv` export
  device.  The AUTH token is never reported by either surface.
- Stats in `/proc/dtfs-srv/stats` (counters incl. batch/read/write counters +
  `mem_used/mem_cap/mem_peak`).

## M3 scope (chunk store, COW tree, clone)

- Content-addressed chunk store (`dtfs_srv_chunk.c`): SHA-256 through the
  kernel crypto API with an `xxh64()` fallback, xarray index behind an
  rwsem, two-phase dedup with a full `memcmp` verification (the hash only
  selects the slot), refcounted with budget-charged payloads.  One chunk is
  at most `DTS_PAYLOAD_MAX` (1 MiB, the frozen frame cap); cid 0 means
  failure.
- Per-inode 16-way radix COW extent tree (`dtfs_srv_tree.c`): extent ->
  chunk id, granularity `tree_gran` (4 KiB..1 MiB power of two, default
  256 KiB).  Writes copy shared nodes, whole-extent overwrites store without
  a bounce buffer, partial writes do trusted RMW (`[0, size)` only), and
  truncate/grow never resurrects stale bytes: holes read as zeros.
- CLONE(38) is whole-file reflink in O(1): the destination tree publishes
  the source extent root with one refcount bump and copies `size`; no chunk
  I/O, later writes on either side COW.  Snapshots use the same primitive.
  Both handles are validated against the mount and the two inode locks are
  taken in ino order, so crossing clones cannot deadlock.  The destination
  handle must be writable (an O_RDONLY dst handle returns EBADF, the same
  rule as WRITE(10)) and the destination must be empty (non-empty returns
  EBUSY); the full errno contract is frozen in `kernel/WIRE.md`.  The
  client's FICLONE (`remap_file_range`) maps onto this op; range clones and
  dedup are not supported.
- Two **test-only** module parameters back the VM gate: `caps_clear` (uint
  mask removed from the CAPS grant, e.g. 32 clears DTFS_CAP_CLONE so the
  client's local EOPNOTSUPP fallback is exercised) and `clone_delay_ms`
  (0..5000 ms inserted before CLONE handling, runtime-writable, used by
  `tests/kernel/vm-srv/guest/t_clone.c` to land a concurrent append inside
  the clone window).  Neither is ever set on a production service.
- Load-time selftest: `tree_selftest=1` runs `dts_tree_selftest()` at init
  (build/write/read/clone isolation/truncate/free; it exercises the chunk
  store end to end).  A failure aborts module init.

## Volatile snapshots (SNAPSHOT(45), 2026-11-18)

The pure kernel stack can snapshot a subtree, list/delete snapshots by name
and clone a snapshot back into the live namespace without any Rust control
plane: `dtfs_srv_snapshot.c` keeps an in-memory registry (module parameter
`max_snapshots`, default 64) and core.c implements the capture.  A capture
deep-copies the namespace metadata (attributes, timestamps, xattrs, symlink
targets, hard links) while regular-file data trees are shared O(1) through
`dts_tree_clone()` (COW on either side afterwards), so cost is O(inodes) and
independent of file bytes.  Copied inodes are marked read-only: every
mutating op answers `EROFS`; reads (GETATTR/READ/READDIR/LOOKUP/READLINK/
XATTR_GET/LIST) keep working.  DELETE tears the copy down and frees it
immediately when unreferenced (the zombie grace is deliberately bypassed:
snapshot trees never enter the live namespace), so `snapshot_bytes`
references and `snapshot_inodes` drop at delete time.  Everything is memory
state: a module unload drops all snapshots, nothing is checkpointed, and the
Rust durable snapshot face (its own RPC, persistent, cross-node) is a
separate, non-interoperable feature.  Wire contract: `../WIRE.md`; design:
`../../prd/kernel-snapshot.md`; client admin:
`/proc/dtfs-<mount_id>/snapshots` (create/delete/clone lines, list on read).

## Export stream and content face (M5 K1, 2026-11-18)

`/dev/dtfs_srv` serves the KEP v1 export stream with class CHECKPOINT and
staged chunk bytes with class CONTENT, driven by ioctls CHECKPOINT,
EXPORT_ACK, CHUNK_READ and CHUNK_ACK; `GET_INFO` advertises
`DTFS_SRV_CAP_CHECKPOINT` only when the chunk store uses SHA-256 identities
(fail closed).  `dtfs_srv_export.c` keeps a bounded dirty-inode queue and
tombstone ring (overflow degrades to `baseline_required`), emits absolute
NODE/DIRENT_ADD/EXTENT records per changed inode with a capture-then-recheck
generation, serves a full ascending-inode baseline with a volatile-snapshot
registry battery, and forms a CUT only on an empty queue/ring/battery.
Reader cursors are retained until `EXPORT_ACK`; content reads take a chunk
reference per read (never pinning the exporter into the reclaim path) and
durability is tracked per SHA-256 digest.  Frozen wire layout:
`dtfs_srv_export.h`; design: `../../doc/design/srv-kernel-bos-export.md`;
vm gate: `../../tests/kernel/vm-srv` (`t_export`).  The Rust publisher
(K2+), five-bucket S3 run (K3) and kernel cold restore (K4) are still open.

## Hot-upgrade arbiter and managed slots (A13 H3/H4/H8/H10, 2026-11-18/19)

`dtfs_srv_arbiter.ko` (`dtfs_srv_arbiter.c/h`) is the resident arbiter of
`doc/design/srv-hot-upgrade.md` §3–§4: slot registry (one module reference
per registered slot), blob table (export streams), resource handle table
(listener/accepted socket tokens with COMMIT-time ownership transfer),
activation epoch counter, per-epoch frozen counter blocks with a bounded
request sample ring (ABI minor 2), and the handover executor
(probe → park → drain → export → import → adopt → activate → COMMIT →
detach-only retire) with per-stage watchdog budgets, a whole-handover cap,
an abort path that resumes the old slot, and a test-only abort-injection
hook.  It never touches FS state and never enters the data path.

`dtfs_srv.ko` / `dtfs_srv_b.ko` stay standalone by default; when the
arbiter's exported `dtfs_core_ops_v1` symbol is present at init they
become managed slots (`managed=` module parameter: -1 auto, 0 off, 1
require): they skip the genl/proc/dev control plane and the listener, and
the arbiter starts them.  The ops ABI is v1 minor 2 (append-only: the
minor-1 `blob_len/blob_read/slot_register/slot_unregister` tail, the
OPTIONAL `HANDOVER_ENV` record 0x00E1 that carries the published socket
tokens plus every connection's frozen rx cursor and half-frame bytes, and
the minor-2 `epoch_block/request_ring` upcalls).  A slot fetches its
counter block at start/activate/commit and accumulates requests, errors,
opcode/errno mix, bytes, max request latency, max completion gap, park
window and (when enabled) request-ring samples with no per-request
upcall; a minor-1 slot interoperates with a minor-2 arbiter and simply
leaves accounting off.

The test-only `/proc/dtfs-srv-arbiter/{handover,shutdown,requests}` files
(`test_hooks=1`) drive the executor synchronously and dump the request
ring; `/proc/dtfs-srv-arbiter/status` always carries the epoch counters,
sealed epoch history and the extended handover line
(`epoch_before/after`, `abort_stage`, `abort_err`, `wd_timeouts`,
`injected`, `records`).  Generic-netlink 7–12 and the `/dev` evidence
categories remain the H10 Rust control-plane lane.  Watchdog budgets and
the injection hooks are module parameters (`stage_*_ms`, `total_ms`,
`inject_stage`; slot side `inject_stall_stage/inject_stall_ms` and the
opt-in export progress watchdog `stage_timeout_ms`).  Note for
deployments: the frozen `dtfs_slot_config` has no listener port field, so
the orchestrator passes `port=`/`bind_addr=` to the slot modules exactly
as to the arbiter (the ABI/delivery gap is recorded in the design
landing note).  A and B link the same objects, so `KBUILD_MODNAME` is
not a per-module identity; the slots register and self-report through
`THIS_MODULE->name`.

## Known gaps

- **O_TMPFILE is closed but the gate marker is still soft.**  The server
  answers TMPFILE(29) (unnamed inode + pin handle) and the 2026-11-12 client
  fix (`finish_open()` at the end of `.tmpfile`, the cause of the ENOENT) made
  the guest probe pass (`MARK:tmpfile-ok`).  The VM harness still records a
  failure as `MARK:tmpfile-known-gap` instead of failing the gate; that
  tolerance should be hardened now that the path works.
- **Client export ops landed 2026-11-12; xino still needs an overlay run.**
  The client superblock sets `s_export_op` (`encode_fh` = FILEID_INO32_GEN
  over the ino plus generation; `fh_to_dentry` = GETATTR + iget + generation
  check).  Server inos are monotonic and bounded (`max_inodes` module
  parameter, default 2^20) so the 32-bit file handle is exact, but
  `i_generation` is always 0: after a server rebuild old handles fall back to
  ESTALE/ENOENT, which is acceptable for NFS re-export but not a stable
  identity.  Whether overlayfs drops its `xino=off` warning on DTFS is still
  unverified (needs an overlay-on-DTFS acceptance run).
- **Only whole-file reflink.**  FICLONE maps to CLONE(38); FICLONERANGE,
  partial ranges and `REMAP_FILE_DEDUP` return `EOPNOTSUPP` (clients fall
  back to a full copy).
- Data channel (CAP bit0), zero-copy sending (M4), BOS publication and
  kernel cold restore (M5 K2–K6), per-user identity model (M2) and
  non-UTF-8 name rejection are still open; see
  `doc/design/kernel-core-datapath.md`.

## Build

Static compile only; this module is never loaded by the build.

```bash
bash src/dtfs/kernel/srv/build.sh --output /tmp/dtfs-srv-build
```

`build.sh` defaults to the host 6.8 kbuild tree
(`/usr/src/linux-headers-6.8.0-124-generic`, the DTFS dev/CI image kernel)
with host GCC 13, and re-validates target release, compiler major and module
vermagic against the host Linux 6.8+ kernel headers tree
(see `../FORENSICS.md` §6.1).  Bazel target:

```bash
bash src/dtfs/scripts/bazel.sh build //:dtfs-srv-kernel
```

The Bazel rule (`//bazel:kernel_srv.bzl`) names the 6.8 kbuild tree and
`/usr/bin/gcc-13` as rule attributes and reads them from the sandbox
read-only; it does not materialise a 5.15 repository for the srv target.
The build receipt records target kernel, compiler, `Module.symvers` hash and
per-source hashes.

## Load (test nodes / VM only)

```bash
sudo insmod dtfs_srv.ko port=7901 bind_addr=127.0.0.1 auth_token=<token> \
  max_bytes=268435456 max_conns=64
```

`port=0` (default) leaves the listener off.  `auth_token` is read-only in
sysfs (0400); an empty token accepts any non-empty AUTH token (test-only).
`max_conns` defaults to 4096 and clamps to 1..16384; multi-mount and stress
workloads run 64..4096 and the saturation gates test explicit smaller caps (e.g. 32 or 128).
`max_inodes` (default 1048576, clamp 65536..1073741824) bounds the
server-allocated ino range that SNAPSHOT(45) captures/clones draw from; a
1M-file capture consumes ~1M numbers, so the snapshot/clone lane loads with
`max_inodes=33554432`.  The ceiling stays below the client ino-lease base at
2^40, so server- and client-minted inos never collide.
An accepted socket also gets a 30 s send timeout and an unauthenticated
connection is closed after a 30 s AUTH deadline (B12: every wait on a
connection must be bounded, and a mount's remaining connections are closed
by the server when its record is reclaimed).  `zombie_grace_ms` (0644) and
`pressure_wait_ms` are tunable at runtime; `tree_gran` and `tree_selftest`
are init-time.

## VM smoke gate

```bash
bash src/dtfs/tests/kernel/vm-srv/run-vm-srv-smoke.sh --cycles 2
```

Boots the host 6.8.0-124 kernel in QEMU (`--kernel` can select the pinned
5.15.0-181 image only with a 5.15-compatible client source; the current
client is 6.8-only), loads `dtfs_srv.ko` and the unchanged `dtfs.ko` client
in the same guest, mounts over loopback with the speed-mode options
`exclusive=1,fsync=memory` (exclusive claim + memory fsync) and runs
pin-semantics, xattr, mknod, cold-read/remount, fsstress, churn and unload
cycles.  The serial log and `report.json` in the evidence directory are the
gate result; see `../../tests/kernel/vm-srv/README.md` for the harness and
its strict invocation.
