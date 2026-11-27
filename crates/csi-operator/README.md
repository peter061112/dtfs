# dtfs-csi-operator

DTFS CSI driver operator: renders and validates the DTFS CSI stack manifests
and supervises the controller/node processes of the stack. It is the main
binary of the `csi-operator` image and runs as PID 1 of the controller
Deployment and the node DaemonSet (UC-030 A2). In `.csidata` mode (below)
the controller Deployment is not rendered and the DaemonSet is the only
workload.

## Build & test

The Rust toolchain and Cargo inputs are prepared per worktree via
`bazel build //:dtfs-csi-operator`:

```bash
export PATH="$PWD/.tools/rust/bin:$PATH" CARGO_HOME="$PWD/.cache/cargo"
cargo build -p dtfs-csi-operator
cargo test -p dtfs-csi-operator
```

## CLI

| command | meaning |
| --- | --- |
| `version` | print `dtfs-csi-operator <CARGO_PKG_VERSION>` (embedded version) |
| `render --config <F> --out <D>` | parse the config, write the rendered manifests to `<D>`, print the written file list |
| `validate --dir <D>` | re-validate the rendered manifests in `<D>`, print the conclusion |
| `run --mode controller\|node --config <F>` | supervise the configured child processes |

Exit codes: `0` success / normal stop · `1` operation or supervision failure
(including a forced stop) · `2` usage or configuration error.

## Supervision (`run`)

- Starts every process of the selected list (`controller_processes` for
  `--mode controller`, `node_processes` for `--mode node`). argv[0] must be an
  absolute path and must exist before start; the child environment is the
  operator environment overlaid with the process `env` map (config wins).
- Each child is spawned in **its own process group** (pgid = its pid); every
  TERM/KILL targets the whole group (`kill -<sig> -- -<pgid>`), so helper
  processes a child forked (e.g. mount helpers) are stopped and killed with
  it. Names/pattern kills (`pkill`, `killall`) are never used.
- Every TERM and every KILL is preceded by a `ps -p <pid> -o command=`
  assertion that the leader's live command line sits under its configured
  private path (argv[0]); a mismatching or unreadable command line is never
  signaled — the run then waits for the child's natural exit.
- Abnormal exit (non-zero code or signal death) restarts the process with a
  bounded backoff (100 ms × 2ⁿ, capped at 1 s) and a budget of at most
  5 restarts per process per 60 s window. Exhausting the budget stops the
  whole run and exits `1`. A clean (zero) exit marks the process finished;
  once every process has finished, `run` exits `0`.
- When a child exits, any leftover members of its process group are TERM-ed
  and swept with KILL after 2 s (`GroupSweep`).
- On SIGTERM/SIGINT: graceful stop — assert, then `kill -TERM` each group.
  After a 10 s grace period a still-running group receives SIGKILL after the
  same assertion; the grace timer re-arms after every escalation attempt
  while children still run. A child that **crashes** (exits non-zero on its
  own) inside the shutdown window makes the stop "not clean": `run` exits
  `1` instead of `0`.
- A **second** SIGTERM/SIGINT forces exit: assert-then-KILL all remaining
  groups and exit `1` immediately without waiting; a third signal hard-exits
  the process.
- Orphaned zombies reparented to the operator (PID 1 in the container) are
  reaped by a minimal reaper (targeted `waitpid(pid, WNOHANG)`, ECHILD
  tolerated) on a 2 s tick and at exit; managed children are only ever
  waited by their own watcher.

## Residual boundaries

- The **process group is the identity unit** for a supervised process's
  descendants: group members inherit the pgid of a leader we spawned and
  cannot join it from outside, but grandchildren that call `setpgid`/`setsid`
  to escape the group are outside the sweep's reach — they are neither killed
  nor tracked. Pathological pid reuse of a dead group's pgid before the sweep
  fires is guarded only by the pre-TERM/pre-KILL leader assertion and kernel
  pid allocation, not by a per-member assertion.
- The forced stop (second signal) does not wait for children to actually
  die; inside a container the PID namespace teardown is the outer bound.
- Zombie reaping only covers children reparented to the operator. Outside a
  container (bare dev runs) orphans reparent to the host init instead.

## Config

JSON matching `render::Config` in `src/render.rs`. Validation enforces:
image references of the exact form
`<registry>/<lowercase repo path>[:tag]@sha256:<64 hex>`;
DNS-1123 names for namespace/service_account/storage and snapshot class;
`reclaimPolicy`/`deletionPolicy` ∈ {Delete, Retain}; `volumeBindingMode` ∈
{Immediate, WaitForFirstConsumer}; Kubernetes quantity strings for
cpu/memory; and non-empty `node_processes` (plus non-empty
`controller_processes` unless `.csidata` mode is enabled).

Optional `.csidata` section (prd/csidata-pv-design.md), disabled by default:

```json
{"csidata": {"enabled": true, "host_path": "/srv/dtfs",
             "server_mode": "fs", "driver": "bind"}}
```

`server_mode` is `rpc` (Rust HTTP control plane, FUSE test stacks; default)
or `fs` (local POSIX on the hostPath base, kernel stack). `driver` is the
StorageClass default `kernel` (DTFS client mount) or `bind` (bind-mount the
host subtree). `fs` requires `bind`; the recommended kernel-stack pairing is
`server_mode=fs, driver=bind`. The DTFS token Secret is only rendered for
`rpc`.

`host_path` must be a canonical absolute non-root path (`/srv/dtfs`; `/`,
`//`, `/.`, trailing slashes and `..` are rejected); it is the node's single
kernel DTFS superblock mount. In this mode the StorageClass is fixed to
`volumeBindingMode: WaitForFirstConsumer`, `allowVolumeExpansion: false` and
the `csidata=true` / `driver=kernel` parameters; a config that overrides
either parameter is rejected.

## Rendered stack

`render` emits ConfigMap (carrying the effective `csi-operator.json` the
Pods mount at `/etc/dtfs`), CSIDriver, ServiceAccount, RBAC
(ClusterRole/ClusterRoleBinding), controller Deployment, node DaemonSet,
StorageClass and VolumeSnapshotClass. The registry **state volume is a
hostPath** under the configured `csi_state_dir` (durable local volume per the
`crates/csi` invariant — never emptyDir, never a DTFS PVC). `validate`
re-checks all of these kinds, the ConfigMap payload, and the durable state
volume.

With `csidata.enabled` the rendered stack becomes DaemonSet-only: no
controller Deployment; the node DaemonSet gains a read-write hostPath volume
at `<csidata.host_path>/.csidata` with `mountPropagation: Bidirectional`
(type `Directory`). Mounting the reserved root itself — instead of its DTFS
parent — keeps the stack fail closed: a failed systemd DTFS mount leaves
`host_path` as an empty local directory, while `<host_path>/.csidata` only
exists inside a live DTFS superblock (the node bringup
`dtfs-runner-storage.service` creates `/.csidata` 0700 only after a
successful mount; if the mount failed the path is absent and the DaemonSet
fails closed). The administrator-installed Spot guard
directory is mounted read-only at `/opt/dtfs/kernel` (the example node
process uses `/opt/dtfs/kernel/preflight.py`). The StorageClass defaults to
`csidata=true`, `driver=kernel`, `snap-from=""` and is pinned to
`WaitForFirstConsumer` / no expansion. `validate` enforces the hostPath
`Directory` type, the base/guard mounts and the kernel-only StorageClass, and
rejects a stray controller Deployment. `render` validates the in-memory
manifests before writing and prunes stale files it owns (for example
`controller.json` after switching a reused output directory to csidata mode).

## Inline `.csidata` provisioner

When `csidata.enabled`, `run --mode node` also supervises the operator itself
in `provision` mode (a self-child of the existing supervisor, not a Pod). Each
node's provisioner:

- lists StorageClasses/PVCs/PVs every 2 s (the offline minimal client has no
  watch streaming) and only handles PVCs whose StorageClass has
  `provisioner: csi.dtfs.io`, `csidata=true` and
  `volumeBindingMode: WaitForFirstConsumer`, and whose
  `volume.kubernetes.io/selected-node` annotation equals this pod's node
  (`DTFS_NODE_ID`). Leadership is per node; no cluster-wide election is used.
- draws an id8 (`csidata.rs`) and claims `/.csidata/<id8>` with a 0700
  root:root server `mkdir` (server `EEXIST` re-draws); when `snap-from` is set
  (`dtfs.io/snap-from` PVC annotation overrides the StorageClass parameter) it
  uses the server `clone` RPC with `source=snapshot:<snap>` and normalizes the
  cloned root to 0700 root:root.
- applies the PVC storage request as a server-side `quota_set` (0 skips) in
  `rpc` mode; in `fs` mode the kernel server has no quota operation, so a
  non-zero request only emits a `CapacityNotEnforced` Event and provisioning
  continues (capacity is advisory in kernel v1). snap-from is rejected in
  `fs` mode with an Event because kernel v1 has no snapshot facility. `fs`
  paths are confined to the base (`/.csidata` and `/.csidata/<id8>` only;
  traversal or non-id8 basenames are refused before any syscall) and the base
  must be covered by a `dtfs` mount, checked from `/proc/self/mountinfo`, and
  rejects `spec.dataSource`/`dataSourceRef` claims with a `ProvisioningFailed`
  Event pointing at `dtfs.io/snap-from` instead of silently provisioning an
  empty volume.
- re-reads the PVC right before the PV create; a changed uid, a bound
  `volumeName` or a different selected-node aborts and cleans the candidate
  directory. Any PV create error is re-checked by name: a matching claimRef
  converges, a confirmed 404 cleans the directory, and an unreadable recheck
  records the directory in `<csi_state_dir>/csidata-orphans.json` for a later
  sweep after the grace period.
- creates the PV (`dtfs<base><id8lower>`, handle `csidata:<id8>`, attributes
  `subdir`/`driver`/`csidata=true`, claimRef, PVC accessModes, SC
  reclaimPolicy, nodeAffinity pinned to this node) with a cleanup finalizer.
  The data-plane driver comes from the StorageClass `driver` parameter (else
  `csidata.driver`); a `bind_base` parameter is copied into the PV attributes.
  The fs backend refuses to emit `kernel` and always uses `bind`.
  An existing PV for the claimRef and a create `AlreadyExists` both converge.
- on deletion of a PV with `reclaimPolicy: Delete`, only the node selected by
  the PV nodeAffinity cleans up, and only after the claim is released (target
  PVC gone, Released phase, or a different uid with the same name), with
  VolumeAttachments and the local CSI `registry.json` showing no
  attachment/stage use; malformed `csidata:` handles are blocked. `Retain`
  releases the finalizer without deleting data. Identical per-PVC/PV Events
  are throttled for 5 minutes.

The Kubernetes API client is a minimal in-cluster REST client (`src/k8s.rs`)
with an injectable transport: the dtfs-ci offline Cargo registry has no
`kube`/`k8s-openapi` crates, so the provisioner only implements GET/list/
create/merge-patch over the projected service-account token. Tests drive fake
API-server and DTFS RPC transports. The DaemonSet renders a projected
service-account token volume with `automountServiceAccountToken: false`.
Only the `rpc` backend renders the DTFS server admin token Secret: create
`dtfs-csi-rpc-token` (override with `csidata.token_secret`/`token_key`) with
key `token` containing the DTFS admin token; it is mounted read-only at
`token_file`. In `fs` mode render removes `DTFS_ENDPOINT`/`DTFS_TOKEN_FILE`
from the node process env (kernel nodes have no HTTP control plane) and, for
`driver=bind`, injects `DTFS_CSI_HOST_BASE=<host_path>/.csidata`. The
ClusterRole grants exactly what the provisioner calls — PV get/list/create/
patch/delete, PVC get/list, StorageClass get/list, VolumeAttachment get/list,
VolumeSnapshot/VolumeSnapshotContent get/list/patch (annotations only) and
event create — and no Lease or VolumeSnapshotClass access. For dynamic volumes the provisioner
also owns Delete semantics: a live PV with `reclaimPolicy: Delete` whose claim
is released (phase Released, or claimRef target gone/uid changed) runs the same
VolumeAttachment/stage safety chain, removes the backend tree, drops the
cleanup finalizer and deletes the PV object (pvc-controller does not delete CSI
PVs); Retain objects are left untouched.

For kubelet registration the `.csidata` node process receives
`--registration-socket /registration/csi.dtfs.io-reg.sock
--plugin-socket /plugin/csi.sock`
(matching the `registration-dir` and `plugin-dir` mounts, the latter moved
from `/csi` to `/plugin` for csidata only); `dtfs-csi` serves the k8s
pluginregistration `GetInfo` itself, so no node-driver-registrar sidecar is
needed. Legacy mode keeps the old `/csi` mount and no registration args.

## Tests

`cargo test -p dtfs-csi-operator` covers the manifest render/validate
round-trip (including the pinned-image grammar, config value validation,
RBAC/ConfigMap completeness and the hostPath invariant) and the supervision
behavior — restart budget, graceful stop, pre-TERM/pre-KILL assertions and
their refusal path, group kill of grandchildren, shutdown-window crashes,
forced exit on a second signal, and zombie reaping — with absolute-path fake
processes (`/bin/true`, `/bin/false`, `sleep`, `bash`). No real DTFS
component is started. It also covers the pure `.csidata` helpers (id8
generation with injected RNG, directory/handle mapping, PV-name mapping,
DNS-1123 subdomain validation, conflict re-draw), both render modes, and the
inline provisioner state machine against fake Kubernetes/DTFS servers
(selected-node filtering, snap-from priority, idempotency, conflict re-draw,
deletion/finalizer handling and failure events).
