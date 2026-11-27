# Bounded eBPF Syscall Observer

This directory contains an optional Rust eBPF observer (`bpf/program`) and
userspace Prometheus metrics agent (`bpf/agent`).

The eBPF program attaches to four syscall entry tracepoints and counts events
scoped to a single configured cgroup ID using fixed-size maps (no path, inode,
or chunk labels).

## Build requirements

Both crates are isolated from the main workspace so that builds on hosts
without an eBPF toolchain do not fail:

- `bpf/program`: requires a Rust nightly toolchain with `rust-src`,
  `bpf-linker`, and target `bpfel-unknown-none` (`-Z build-std=core`).
- `bpf/agent`: standard Rust userspace binary (`cargo build --release`).

Configure `DTFS_BPF_OBJECT`, `DTFS_CGROUP_ID`, and optionally
`DTFS_METRICS_LISTEN` before running the agent. The agent fails closed on
verifier, attach, or map errors rather than emitting synthetic zero metrics.
