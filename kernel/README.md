# DTFS Linux Kernel Modules (`dtfs.ko` & `dtfs_srv.ko`)

This directory contains the native Linux 6.8+ kernel implementations of DTFS:

- **`dtfs.ko`** (`kernel/dtfs.c`, `kernel/dtfs.h`, `kernel/dtfs_cache_disk.h`):
  Native VFS/TCP client filesystem speaking the [DTF1](WIRE.md) binary wire
  protocol directly without FUSE or userspace data-path hops. Includes
  writeback buffering, bounded local-disk read cache, hot mount prefetch, and
  lazy on-demand `user.sha256` digest xattr generation for Bazel acceleration.
- **`dtfs_srv.ko`** (`kernel/srv/`):
  Kernel-side DTFS filesystem core and DTF1 data plane server module (see
  [srv/README.md](srv/README.md)).

## Building

Requires Linux 6.8+ kernel headers (`linux-headers-$(uname -r)`) and GCC 13+:

```bash
# Via Bazel (recommended):
bazel build //:dtfs-kernel //:dtfs-srv-kernel
bazel test //:digest-xattr-unit-test //:cache-disk-params-test

# Or directly via kbuild wrapper scripts:
bash kernel/build.sh --with-srv
```

Both `kernel/build.sh` and `kernel/srv/build.sh` perform static compilation
only—they verify module `vermagic` against the target kbuild headers, emit a
SHA-256 `build-receipt.json`, and never load modules or mount filesystems.

## Key Module Parameters (`dtfs.ko`)

| Parameter | Default | Description |
| --- | --- | --- |
| `digest_xattr` | `1` | Enable lazy `user.sha256` digest xattr support (`0` disables) |
| `digest_xattr_name` | `user.sha256` | Extended attribute name queried by Bazel (`--unix_digest_hash_attribute_name`) |
| `digest_xattr_max_bytes` | `2147483648` (2 GiB) | Max file size eligible for lazy SHA-256 generation; larger files return `ENODATA` |
| `digest_xattr_workers` | `2` | Bounded worker concurrency for lazy digest computation |
| `digest_xattr_eager` | `0` | Opt-in background eager hashing (`0` = pure on-demand lazy mode, recommended) |
| `digest_wait_ms` | `5000` | Upper wait bound for synchronous lazy `getxattr` before returning `ENODATA` fallback |

See [../docs/lazy-sha256-bazel-optimization.md](../docs/lazy-sha256-bazel-optimization.md)
for full details on the lazy SHA-256 design, consistency guarantees, and Bazel
cold-start benchmarks.
