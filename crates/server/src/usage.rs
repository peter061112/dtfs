// SPDX-License-Identifier: GPL-2.0-only
//! Server-side per-directory usage cache (K-13/K-14, 2026-11-16 user ruling).
//!
//! The HTTP admin plane answers `usage` from this cache: a subtree BFS over
//! the in-memory tree summed as logical file bytes + inode count, cached per
//! directory with a 60 s TTL.  The user ruling allows minute-level error and
//! demands fast returns; the walk here is pure memory (no I/O), so a miss
//! recomputes inline — unlike the kernel server, which walks live locked
//! structures and therefore refreshes asynchronously (warming state).
//!
//! States mirror the wire protocol (kernel/dtf1_proto.h USAGE states):
//! normal / degraded (walk failed); warming/stale never occur here because
//! the recompute completes before the reply, and client-side states
//! (upload_lag/budget_wait) are the CLI's own composition.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use dtfs_core::model::{Kind, Tree, INODE_PAGE_SHIFT};

/// The user ruling allows minute-level error; one TTL for every platform.
pub const USAGE_TTL: Duration = Duration::from_secs(60);
/// Bounded cache: only directories that were actually queried get an entry.
const MAX_ENTRIES: usize = 65_536;

#[derive(Clone, Copy)]
struct Entry {
    used_bytes: u64,
    files: u64,
    computed: Instant,
}

struct Cache {
    entries: Mutex<HashMap<u64, Entry>>,
}

fn cache() -> &'static Cache {
    static CACHE: OnceLock<Cache> = OnceLock::new();
    CACHE.get_or_init(|| Cache {
        entries: Mutex::new(HashMap::new()),
    })
}

/// One usage answer, shaped for the CLI (`state` names match the DTF1 enum).
pub struct Snapshot {
    pub used_bytes: u64,
    pub files: u64,
    pub age_ms: u64,
    pub state: &'static str,
}

/// Breadth-first subtree walk: logical bytes (`stat.size` sum, `du
/// --apparent-size` semantics) and inode count including directories.
/// Hardlinks are counted once per name — the same documented approximation
/// as the kernel server.
pub fn subtree_usage(tree: &Tree, root: u64) -> Option<(u64, u64)> {
    let has_cold = tree.inodes.has_cold_pages();
    if (has_cold && tree.inodes.cold_page_digest(root >> INODE_PAGE_SHIFT).is_some())
        || !tree.inodes.contains_key(&root)
    {
        return None;
    }
    let mut stack = vec![root];
    let mut bytes = 0u64;
    let mut files = 0u64;
    while let Some(ino) = stack.pop() {
        if has_cold && tree.inodes.cold_page_digest(ino >> INODE_PAGE_SHIFT).is_some() {
            // Pure-memory usage walk hit an evicted cold page: fail safe so
            // `usage::query` surfaces `state = "degraded"` instead of returning
            // a silently truncated `"normal"` count.
            return None;
        }
        let Some(node) = tree.inodes.get(&ino) else {
            continue;
        };
        bytes += node.stat.size;
        files += 1;
        if node.stat.kind == Kind::Dir {
            stack.extend(node.children.values().copied());
        }
    }
    Some((bytes, files))
}

/// Query the cache for `ino`; `refresh` forces a recompute.
pub fn query(tree: &Tree, ino: u64, refresh: bool) -> Snapshot {
    let now = Instant::now();
    let mut entries = match cache().entries.lock() {
        Ok(guard) => guard,
        Err(poison) => poison.into_inner(),
    };
    let previous = entries.get(&ino).copied();
    if let Some(entry) = previous {
        let age = now.saturating_duration_since(entry.computed);
        if !refresh && age <= USAGE_TTL {
            return Snapshot {
                used_bytes: entry.used_bytes,
                files: entry.files,
                age_ms: age.as_millis() as u64,
                state: "normal",
            };
        }
    }
    match subtree_usage(tree, ino) {
        Some((used_bytes, files)) => {
            if previous.is_some() || entries.len() < MAX_ENTRIES {
                entries.insert(
                    ino,
                    Entry {
                        used_bytes,
                        files,
                        computed: now,
                    },
                );
            }
            Snapshot {
                used_bytes,
                files,
                age_ms: 0,
                state: "normal",
            }
        }
        None => {
            // Keep the previous value visible; the caller sees the state.
            let (used_bytes, files) = previous
                .map(|e| (e.used_bytes, e.files))
                .unwrap_or((0, 0));
            Snapshot {
                used_bytes,
                files,
                age_ms: previous
                    .map(|e| now.saturating_duration_since(e.computed).as_millis() as u64)
                    .unwrap_or(0),
                state: "degraded",
            }
        }
    }
}

/// Test-only reset so a fresh `Fs` fixture never inherits another test's
/// entries for the same inode numbers.
#[cfg(test)]
pub fn reset_for_test() {
    if let Ok(mut entries) = cache().entries.lock() {
        entries.clear();
    }
}
