# Configuration inputs

`server.example.json` uses a deliberately invalid S3 endpoint. Set it to the
approved backend and configure the named secret environment variables; do not
put secret values into JSON. S3 and local_backend are mutually exclusive.
`server.local-test.json` is explicitly non-production, uses a test-only identity,
and reports file persistence rather than claiming S3 persistence.

The cache and backend directories must be independent, owned by the service UID,
and on dedicated DTFS nodes. The example is a small initial budget, not a 20G
performance recommendation. Preserve measured non-heap/OS reserve outside these
budgets; cgroup memory.max alone is not a proof of no OOM.

Server source validates usernames/secrets/production flags and memory/capacity
limits. Provision the secret environment through the approved credential store;
never commit runtime config containing passwords, tokens or S3 keys.


## Performance profile (A4 cold build)

Run A4 cold-build regressions with `"profile": "performance"` and never with a
profile that disables the packed/grouped/page overwrite paths: apt/dpkg stalls
for more than 500 seconds at `ca-certificates` on a cold build when those write
paths are off. The performance profile enables `packed_overwrites`,
`grouped_overwrites`, `page_overwrites`, `checkpoint_group_packs`,
`checkpoint_compression`, `checkpoint_page_deltas`, `volatile_packed_writes`
and `volatile_raw_extents` (keeping `compact_group_overwrites` off, which
conflicts with page overwrites), raises the memory floors to 8 GiB / 4 GiB hot
/ 1 GiB inflight / 512 MiB metadata, and prints the memory ledger at startup
(required 6954 MiB, 1238 MiB headroom on that budget). The compat profile is
unchanged.

## Rename-over / unlink zombie grace

`zombie_grace_ms` (server config, default 120000) keeps a replaced or
unlinked inode openable by inode for the grace window after its last handle
closes, so overlay copy-up and writeback can reopen it by ino. It is exported
as `dtfs_zombie_active`, `dtfs_grace_created_total`,
`dtfs_grace_open_hits_total`, `dtfs_grace_reaps_total` and `dtfs_open_ino_enoent_total`; a swept
summary is logged at most once per 5 s. 0 disables the grace (immediate reap).

## Pressure admission

Under memory pressure the server waits up to `pressure_wait_ms` (default
10000 ms; 0 disables waiting) for reservation capacity before answering a
retryable EBUSY on DTF1 or HTTP 503 + Retry-After. ENOMEM is reserved for
unrecoverable startup configuration errors and is never sent to clients.
Wait/reject paths share a throttled log line (at most one per 5 s) and are
exported as `dtfs_pressure_waits_total`, `dtfs_pressure_rejects_total` and
`dtfs_pressure_wait_milliseconds_total`.

## Native C client listener

`native_listen` defaults to null (disabled). On dedicated validation infrastructure,
set an explicit IPv4 bind/port and configure CLI `--kernel-server` / CSI administrator
`DTFS_KERNEL_SERVER` to that same address. `native_workers` bounds concurrent RPC
execution; idle sockets use the separately bounded connection budget. Insufficient
server reserve refuses listener startup rather than silently expanding memory.

Trusted CSI mounts may use an explicitly provisioned root principal to delegate
local process uid/gid; ordinary principals cannot impersonate another owner. Parent
setgid and default ACL inheritance are preserved. Do not place credentials in mount
options: the CLI opens the credential file and passes its live fd to the C module.

The userspace binaries link dynamically against the build host's glibc (e.g.
glibc 2.39 on Ubuntu 24.04). Build or package them against the matching runtime
distribution. The kernel modules are compiled separately against the target
Linux 6.8+ kernel headers.

## Grouped overwrite opt-in

`limits.grouped_overwrites` is a JSON boolean and defaults to `false`. Existing
configurations retain the previous packed v2 overwrite behavior. Set both
`limits.packed_overwrites` and `limits.grouped_overwrites` to `true` to opt in.
Configure `volatile_packed_writes` separately. Each grouped reference consumes
512 bytes of the existing metadata budget for admission. Budget pressure sends
new groups through extent replacement.

Checkpoints that reference grouped objects use schema v3. Use a private backend
prefix when comparing layouts. A namespace with v3 checkpoints requires a server
binary that supports v3, including when the option is turned off.

`limits.checkpoint_group_packs` defaults to `false` and requires grouped
overwrites when enabled. It batches pending group objects into immutable
objects up to 1 MiB. Checkpoints with pack locations use schema v4. Cold reads
request and verify the corresponding range. A v4 namespace continues to require
a v4-capable binary when both write options are turned off.

`checkpoint_segmented` switches checkpoint writes to the segmented v2 format
(manifest plus content-addressed `metadata/seg/<sha>` inode ranges). It is
restart-scoped (read once at startup, like the other checkpoint knobs), off by
default, and readers accept both formats regardless of the switch. With v2,
`checkpoint_segment_inodes` (default 262144, 16..=16777216) and
`checkpoint_segment_parallel` (default 0 = min(8, upload lanes), max 32) size
the segment workers; unchanged ranges are deduplicated by content address.
Hard downgrades to binaries without v2 read support require one full v1
checkpoint with the switch off (ideally after a GC pass) so `metadata/current`
no longer points at a v2 manifest; see prd/checkpoint-segmented-v2.md.

## Write admission v2 (D11-B)

Three tiers from soft to hard (design: `prd/backpressure-persist-decoupling.md`
§3.B). Every rejection maps to EBUSY on DTF1 / HTTP 503 + Retry-After, never to
a data error; the existing memory-budget admission
(`used_bytes <= memory_bytes`) is unchanged.

- `admission.pending_bytes` (tier 1, main gate): in-flight persist bytes —
  capture-frozen change bytes plus segment PUTs, estimated as the sum of the
  changed-segment bytes the running checkpoint materialized. New mutations are
  rejected while this is strictly above the bound; it is released when the
  checkpoint finishes (published or failed). Default `memory_bytes / 4`; an
  explicit value must be 1..=`memory_bytes`.
- `admission.dirty_warn_ms` (tier 2, warn stage): default 30000, accepted
  1..=600000. Crossing it only logs (one line per dirty period) and increments
  `dirty_warn_total` in `status`/metrics; it never rejects. The effective warn
  stage must sit strictly below the effective reject stage whenever the reject
  stage is configured (including via the `dirty_age_ms` alias): a warn bound
  equal to or above it could never be observed before the reject tier fires,
  so the pair is refused at startup with EINVAL naming both effective values
  and their sources. When the reject stage is derived (neither
  `dirty_reject_ms` nor `dirty_age_ms` set) it is always >= the warn bound by
  construction — four times the warn budget, capped at 600000 — and stays
  usable without an explicit reject stage even at the cap.
- `admission.dirty_reject_ms` (tier 2, reject stage): default 120000, or four
  times the warn budget when that is larger, capped at 600000 (so every
  accepted `dirty_warn_ms` value keeps working without an explicit reject
  stage); accepted 1..=600000. A write whose
  oldest un-durable generation is older than this is backpressured until a
  checkpoint publishes. This is also the crash-loss bound clients must assume.
- `admission.dirty_age_ms` (compatibility alias): pre-v2 configurations that
  set only this keep its value as the reject stage, provided that value stays
  strictly above the effective warn stage (the alias below the default 30 s
  warn bound is refused at startup — the warn tier would never be
  observable). Setting the alias and `dirty_reject_ms` together requires equal
  values; disagreeing values are refused at startup.
- `admission.retry_after_secs` unchanged (default 1, 1..=60).

Observability: `status` exposes `pending_bytes`, `pending_bytes_limit`,
`dirty_age_ms`, `dirty_warn_ms`, `dirty_reject_ms`, `dirty_warn_total`,
`dirty_reject_total` and `pending_reject_total`; `/metrics` exports
`dtfs_checkpoint_pending_bytes`, `dtfs_admission_dirty_age_ms`,
`dtfs_admission_dirty_warn_ms`, `dtfs_admission_dirty_reject_ms`,
`dtfs_admission_dirty_warn_total`, `dtfs_admission_dirty_reject_total` and
`dtfs_admission_pending_reject_total`. `rpc_dirty_rejections` keeps its old
meaning (per-server rejection count). A steady-state workload must show zero
rejections; a nonzero `dirty_warn_total` with a flat `dirty_reject_total` is the
expected signal of a long (but bounded) checkpoint window.

`checkpoint_interval_ms` controls background checkpoint pacing. The default is
1000 ms and the allowed range is 1000–10000 ms. Larger intervals amortize
metadata object writes and increase the window for acknowledged unsynced data.
Explicit `fsync` waits for its target generation through the durability barrier.

## Durable-root publication fencing (A08)

Every checkpoint publication ends by moving the single durable root pointer
`metadata/current`. `fencing` controls how that move is protected so a
recovered old writer can never overwrite a newer root (UC-031 A08):

```json
"fencing": {
  "enabled": true,
  "require_conditional": false,
  "max_conflict_retries": 4
}
```

- Startup probes the backend once with one cheap object
  (`fencing/probe-v1`): a conditional create plus an `If-Match` write with a
  deliberately mismatched version. A backend that verifies both headers is
  `capability=conditional`; anything else is `epoch-fallback`. The answer is
  cached for the process and logged as `dtfs fencing: capability=...`.
- **Conditional mode**: the pointer moves with `If-None-Match: *` (genesis) or
  `If-Match: <last observed ETag>` (updates). A 409/412 re-reads the winner,
  decodes its real root generation, and retries only when this writer's
  generation is strictly newer (bounded by `max_conflict_retries`); otherwise
  the publication fails closed (`EEXIST`/`ESTALE`) and the previous durable
  root keeps serving.
- **Epoch fallback** (`require_conditional: false`, the default): the writer
  writes a fencing epoch record (`fencing/durable-v1`) before the pointer PUT
  and re-reads both objects after it. A pointer that no longer names its root,
  or a superseded epoch, fails closed and increments
  `publish_fencing_violations` with an error log. The residual last-writer
  race between the two objects is documented in
  `prd/checkpoint-retention.md`; set `require_conditional: true` to refuse
  startup instead of allowing the fallback.
- All modes refuse to publish a generation below the observed durable
  generation (confirmed fence record plus the recovered pointer generation).
- Layout additions are optional and backward compatible: `fencing/durable-v1`
  is a small JSON record that binaries predating this lane never read or
  write. Pointer and root object formats are unchanged, so old readers accept
  new roots and this reader accepts roots written by old binaries (a missing
  or unknown-version record means generation 0).
- Observability: `status.fencing` reports the resolved capability and the
  counters; `/metrics` exports `dtfs_publish_conflicts_total`,
  `dtfs_publish_fenced_total`, `dtfs_publish_fallback_unconditional_total`
  and `dtfs_publish_fencing_violations_total`.

## Mount-time prefetch (2026-11-16)

`hot` configures the bounded approximate read counter behind mount-time blob
push: `enabled` (default true), `entries` (default 1048576 slots, hard cap
16777216; ~24 bytes per slot, so the default table is ~24 MiB) and `epoch_ms`
(default 600000; a file stays "recently hot" for two epochs). The same file
on the same node is counted at most once per minute (per-file 1-minute dedup);
repeated reads in a minute only raise the raw mark counter
(`dtfs_hot_reads_total`) while `dtfs_hot_counted_total` counts accepted
updates. A full table replaces the minimum-count slot of the key's own 8-slot
probe window and admits the new key with the victim count + 1 — counts stay
approximate (bounded overestimate) and memory never grows. Counting happens
only on real reads: no timer, no background scan, mount-time selection
short-circuits while no read has been marked, and the table itself is
allocated lazily on the first read mark (zero table memory without reads). `prefetch` caps what one `MountPrefetch`
stream may return (`max_dirs`, `max_dir_entries`, `max_meta_bytes`,
`max_files`, `max_blob_bytes`, `max_file_bytes`, `frame_bytes`,
`min_recent_reads`); request values are clamped to these caps and
`max_blob_bytes: 0` means "metadata only". `meta_cache` bounds the server-side
FUSE metadata cache (`entries` default 4096, `bytes` default 32 MiB,
`max_listing_entries` default 65536); entries are version-compared against the
tree generation and permission checks re-run on every hit. Memory for all three
enters the startup memory ledger as `aux_mib`; metrics are exported as
`dtfs_hot_*`, `dtfs_prefetch_*` and `dtfs_meta_cache_*`. Design:
`prd/mount-prefetch.md`.
## Server-side local-disk read cache

`read_cache` is an optional server config object; absent means disabled and
existing deployments are unchanged. It caches `chunks/<sha256>` objects fetched
from the durable backend on a node-local disk, separately from `cache_dir`
(which keeps its write staging, live-set GC and `disk_bytes` accounting).

```json
"read_cache": {
  "path": "/data/dtfs-read-cache/server-0",
  "bytes": 0,
  "percent": 50,
  "min_free_bytes": 107374182400,
  "lookup_workers": 4,
  "lookup_deadline_ms": 10,
  "slow_trip_samples": 2,
  "gate_cooldown_ms": 5000,
  "fill_queue_depth": 8,
  "verify_reads": false
}
```

- `path` must be absolute, on the node's elastic ephemeral disk or local NVMe,
  and must not overlap `cache_dir`. Each server process owns one directory;
  never share it between processes.
- Effective capacity is `min(bytes, percent% of the filesystem total)` with
  `min_free_bytes` kept free; a capacity below one 1 MiB chunk is refused at
  startup. `percent` is 1..=90.
- A lookup waits at most `lookup_deadline_ms` in a bounded worker pool. A
  timeout falls through to the backend; consecutive timeouts (or any IO error)
  gate the disk for `gate_cooldown_ms`, then one probe reopens it. A slow or
  hung disk therefore degrades to the plain network baseline.
- Fills run on one bounded-queue worker after digest verification and never
  delay a read return. Stats are exposed under `read_cache` in the `status`
  RPC; the effective path and capacity are logged at startup.
- Recommended sizing on a 1 TiB local NVMe / ephemeral cache disk: start with
  `percent: 50`, `min_free_bytes: 100 GiB`, and split `bytes` across server
  processes when several share one node.

## Local disk staging bound (A05 server dual path)

`limits.stage_timeout_ms` (default 2000, accepted 1..=600000) bounds how long
one foreground write waits for its local-disk staging write. The atomic staging
write (`chunks/<sha256>` under `cache_dir`) runs on a dedicated background lane
outside the global metadata lock; the foreground waits at most this long for
that one job. A healthy disk completes far inside the bound, so the happy path
is unchanged (the write is on local disk when the RPC returns). A suspended or
very slow data disk makes the foreground fail with the retryable errno EAGAIN
instead of stalling; nothing is acknowledged and no chunk becomes readable
before its atomic rename. Capacity admission for staged writes stays exact:
destination bytes are reserved against `limits.disk_bytes` in memory, so the
ENOSPC boundary is unchanged, and content-addressed dedup still short-circuits
(including a memory fast path for resident clean entries).

Observability: `/metrics` exports `dtfs_disk_stage_slow_waits_total` (completed
foreground waits above 50 ms), `dtfs_disk_stage_timeouts_total` (waits that
expired into EAGAIN, plus full-queue refusals) and
`dtfs_disk_stage_wait_ns_total` (cumulative foreground wait time).
