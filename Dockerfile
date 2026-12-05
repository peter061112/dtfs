# Multi-stage open-source Dockerfile for DTFS userspace binaries.
FROM rust:1.95-bookworm AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
      pkg-config libfuse3-dev libzstd-dev libssl-dev ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY Cargo.toml Cargo.lock usage.md ./
COPY crates ./crates
COPY proto ./proto
COPY third_party ./third_party
COPY doc ./doc
COPY config ./config

RUN cargo build --locked --release \
      --bin dtfs-server \
      --bin dtfs-clientd \
      --bin dtfs-s3 \
      --bin dtfs \
      --bin dtfs-csi \
      --bin dtfs-csi-operator \
      --bin dtfs-gitcached \
      --bin dtfs-git

FROM ubuntu:24.04 AS runtime

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates fuse3 libfuse3-3 libzstd1 libssl3t64 \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder \
    /src/target/release/dtfs-server \
    /src/target/release/dtfs-clientd \
    /src/target/release/dtfs-s3 \
    /src/target/release/dtfs \
    /src/target/release/dtfs-csi \
    /src/target/release/dtfs-csi-operator \
    /src/target/release/dtfs-gitcached \
    /src/target/release/dtfs-git \
    /usr/local/bin/

EXPOSE 7900 7901 7922
ENTRYPOINT ["/usr/local/bin/dtfs-server"]
