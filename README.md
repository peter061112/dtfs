# DTFS — Distributed Temporary Filesystem for High-Intensity CI & Bazel

**DTFS** is a high-performance distributed temporary filesystem built in **Rust**
and **Linux C kernel modules** (Linux 6.8+), engineered for build-intensive CI
runners, large monorepos, and Bazel workspaces backed by S3-compatible object
storage.

> [中文文档 / Chinese Overview](README.zh-CN.md) ·
> [Getting Started](docs/getting-started.md) ·
> [Lazy `user.sha256` Bazel Optimization](docs/lazy-sha256-bazel-optimization.md) ·
> [Architecture](docs/architecture.md) ·
> [Configuration](docs/configuration.md)

---

## Highlights

- **Native Linux 6.8+ Kernel Client (`dtfs.ko`) & Kernel Server (`dtfs_srv.ko`)**:
  Direct VFS-to-TCP data plane over the binary [DTF1](kernel/WIRE.md) wire
  protocol—zero FUSE hops on the hot path, with kernel page-cache writeback,
  batched RPCs (`READ_BATCH`, `WRITE_BATCH`, `META_BATCH`, `LOOKUP_BATCH`),
  local-disk read caching, and hot mount prefetch.
- **Lazy `user.sha256` Extended Attribute for Bazel Startup Acceleration**:
  Eliminates redundant full-file reads and JVM SHA-256 hashing during Bazel cold
  starts (`--digest_function=SHA256 --unix_digest_hash_attribute_name=user.sha256`).
  Digests are computed **on demand** (never eagerly on write), persisted across
  remounts, and invalidated authoritatively by the server before any mutation
  acknowledgement—cutting cold-start read traffic by **97.3%** and beating even
  cold local NVMe `ext4` by up to **1.495x** on an 83,680-file Bazel workspace.
- **Userspace FUSE3 Fallback (`dtfs-fuse`)**:
  Full POSIX FUSE3 client with `compatible`, `isolated-cache`, and
  `isolated-writeback` profiles when kernel modules are unavailable.
- **S3 / Multi-Bucket Checkpoints, CoW Clones & Snapshots**:
  Segmented compressed checkpoints, content-addressed deduplication, copy-on-write
  directory clones (`FICLONE` / RPC `clone`), and durable snapshots.
- **Kubernetes CSI Driver & Operator (`dtfs-csi`, `dtfs-csi-operator`)**:
  CSI v1.9 implementation with volume provisioning, cloning, snapshots, and
  declarative manifest rendering/supervision.
- **Git Mirror Accelerator (`dtfs-gitcached`, `dtfs-git`, `dtfs-git-worktree`)**:
  Node-local bare mirror daemon with `insteadOf` interception and fast worktree
  provisioning.
- **Self-Contained Bazel 9.3.2 Build**:
  Pure Starlark Bazel module extensions pin the Rust `1.95.0` toolchain and all
  `Cargo.lock` dependencies with SHA-256 verification and full support for
  `--downloader_config` mirror rewrites.

---

## Lazy `user.sha256` Bazel Cold-Start Performance

Measured on Linux 6.8 (`16 vCPU / 64 GiB`, Bazel `9.3.2`) with cold mounts
(`umount` + fresh `dtfs mount` / `drop_caches=3`) and clean `--output_base` on
OpenAI `codex` (`rust-v0.171.0`) at `1x` (`10,460` files / `106.7 MB`) and `8x`
(`83,680` files / `853.8 MB`) scale:

| Scale | Configuration | Cold Start `p50` | Bazel JVM CPU `p50` | Page Reads | Network RX |
| --- | --- | ---: | ---: | ---: | ---: |
| `1x` (10,460 files) | DTFS without `user.sha256` | `2,460.8 ms` | `19,260 ms` | `25,567` | `109.98 MB` |
| `1x` (10,460 files) | DTFS `lazy_seed` (1st cold miss) | `2,585.0 ms` | `18,990 ms` | `32,645` | `110.67 MB` |
| `1x` (10,460 files) | **DTFS with `user.sha256`** | **`2,354.4 ms`** | **`18,340 ms`** | **`9`** | **`2.93 MB`** |
| `8x` (83,680 files) | DTFS without `user.sha256` | `6,738.6 ms` | `42,970 ms` | `204,473` | `879.87 MB` |
| `8x` (83,680 files) | Local NVMe `ext4` (cold cache) | `7,463.9 ms` | `41,020 ms` | — | — |
| `8x` (83,680 files) | **DTFS with `user.sha256`** | **`5,352.4 ms`** | **`39,120 ms`** | **`9`** | **`23.50 MB`** |

Read the complete design, consistency protocol, and full benchmark tables in
[docs/lazy-sha256-bazel-optimization.md](docs/lazy-sha256-bazel-optimization.md).

---

## Repository Layout

| Path | Description |
| --- | --- |
| `crates/core` | Filesystem state machine, CoW tree, S3/multi-bucket persistence, checkpoints, GC, lazy SHA-256 |
| `crates/server` | `dtfs-server` HTTP/JSON RPC, gRPC FUSE metadata service, native DTF1 listener, Prometheus metrics |
| `crates/client` | Rust client library (HTTP RPC, gRPC metadata, batching, retry, local disk cache, peer reads) |
| `crates/fuse` | `libfuse3` filesystem daemon with writeback queue and local snapshot overlay |
| `crates/cli` | `dtfs` CLI for mounting (kernel/FUSE), `du`/`df`, clone, snapshots, uploads, and admin ops |
| `crates/csi` | Kubernetes CSI v1.9 driver (`csi.dtfs.io`) |
| `crates/csi-operator` | Declarative CSI stack manifest renderer and controller/node process supervisor |
| `crates/gitcache` | `dtfs-gitcached` & `dtfs-git` local Git mirror accelerator |
| `crates/gitworktree` | `dtfs-git-worktree` fast worktree provisioning utility |
| `crates/kep-exporter` | Kernel export persistence (`KEP`) exporter daemon |
| `kernel/` | Native Linux 6.8+ client module (`dtfs.ko`) and kernel server module (`dtfs_srv.ko`) |
| `proto/` | Shared gRPC protobuf definitions (`fuse.proto`) |
| `web/` | Optional React + MUI web NAS frontend |
| `bpf/` | Optional eBPF syscall tracepoint observer and Prometheus agent |
| `bazel/` | Pure Starlark Bazel build rules (`rust_toolchain.bzl`, `cargo_vendor.bzl`, `cargo.bzl`, `kernel.bzl`) |
| `config/` | Example server JSON configurations (local, S3, multi-bucket S3, performance) |
| `docs/` | User guide, lazy SHA-256 Bazel optimization deep dive, architecture, and configuration reference |

---

## Quick Start (Build with Bazel)

### Prerequisites (Ubuntu 24.04 / Linux x86_64)

```bash
sudo apt-get update && sudo apt-get install -y \
  pkg-config libfuse3-dev libzstd-dev libssl-dev \
  gcc-13 make python3 linux-headers-$(uname -r)
```

Install Bazel `9.3.2` (see `.bazelversion`, e.g., via Bazelisk).

### Build Everything

```bash
# Build all Rust binaries, kernel modules (dtfs.ko, dtfs_srv.ko), and benchmark tools
bazel build //...

# Run host C unit tests and Rust unit tests
bazel test //...
```

Specific targets:

```bash
# Userspace binaries only (no kernel headers required)
bazel build //:dtfs-server //:dtfs //:dtfs-csi //:dtfs-csi-operator \
            //:dtfs-gitcached //:dtfs-git //:dtfs-git-worktree //:dtfs-kep-exporter

# Linux 6.8+ kernel modules (static compilation only; never loads modules)
bazel build //:dtfs-kernel //:dtfs-srv-kernel

# Digest xattr & cache parameter C unit tests
bazel test //:digest-xattr-unit-test //:cache-disk-params-test
```

### Mirror / Offline Downloads (`--downloader_config`)

All external Bazel fetches (`static.rust-lang.org` and `crates.io`) honor
Bazel's standard `--downloader_config`. You can place custom rewrite rules in a
local, gitignored `.bazelrc.local` file without modifying any repository files;
see [bazel/README.md](bazel/README.md).

---

## Quick Start (Run Locally)

```bash
# 1. Export credentials referenced by config/server.local-test.json
export DTFS_CI_PASSWORD="dev-password"
export DTFS_CI_TOKEN="dev-token"
export DTFS_CI_S3_SECRET="dev-s3-secret"

# 2. Start dtfs-server with a local backend
./bazel-bin/dtfs-server config/server.local-test.json

# 3. Query server health and status
curl -fsS http://127.0.0.1:7900/healthz
```

For mounting with `dtfs.ko` or FUSE3, S3/multi-bucket persistence, and Bazel
`.bazelrc` integration, see [docs/getting-started.md](docs/getting-started.md).

---

## License

Userspace crates and build tooling are licensed under the
[Apache License 2.0](LICENSE). Linux kernel modules under `kernel/` are
licensed under `GPL-2.0-only` as declared by their `SPDX-License-Identifier`
headers.
