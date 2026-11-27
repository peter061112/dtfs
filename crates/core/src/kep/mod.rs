//! Kernel export protocol (KEP) v1 consumer.
//!
//! `dtfs_srv.ko` (M5 K1) exports the stable metadata view as bounded KEP v1
//! records over `/dev/dtfs_srv` (frozen in `kernel/srv/dtfs_srv_export.h`):
//! a 52-byte big-endian header followed by a type-specific body, with a CRC32
//! over the body. This module is the Rust half of the design
//! (`doc/design/srv-kernel-bos-export.md`):
//!
//! - [`record`]: strict wire codec — unknown type/version/length/CRC/flags
//!   fail closed (D10/§1.7);
//! - [`mirror`]: absolute-state application (NODE + complete DIRENT/EXTENT
//!   sets, TOMBSTONE, SNAP battery, CUT/BASELINE_END);
//! - [`manifest`]: `DTFSC002`-enveloped KEP manifest/segment encoding. The
//!   manifest carries `dialect: "kernel-kep-v1"` so the native Rust restore
//!   path refuses it (Q5);
//! - [`publish`]: the five-bucket publisher state machine — content →
//!   segments → manifest → fenced `metadata/current` CAS, epoch/generation
//!   monotonicity, cut/epoch invalidation, restart floor and observable
//!   counters.
pub mod manifest;
pub mod mirror;
pub mod publish;
pub mod record;

pub use manifest::{KepManifest, KEP_DIALECT, KEP_SCHEMA};
pub use mirror::{Mirror, MirrorEvent};
pub use publish::{Cut, KepPublisher, PublishConfig, PublishOutcome};
pub use record::{Basis, Record};
