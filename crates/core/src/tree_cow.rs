//! Content-addressed copy-on-write tree and namespace records (UC-031 A5/P4).
//!
//! Design contract (doc/design/storage-bos-cow.md, research synthesis):
//! - immutable nodes of at most 16 KiB, named by SHA-256 of their serialized
//!   bytes; every mutation is a path copy, O(tree depth) node writes;
//! - a namespace record holds complete tree roots (`dentry_root`,
//!   `inode_root`) plus aggregate counters, so a directory clone is a record
//!   that shares the source roots -- no traversal, no inode renumbering;
//! - namespace writes path-copy only the touched inode/dentry paths; clones
//!   stay flat across repeated clone-of-clone operations.
//!
//! This module is deliberately standalone: it does not replace `Fs` yet; the
//! integration lane wires it behind the existing API once the interfaces are
//! frozen (roadmap P4 -> P2 dependency order).
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Serialized size budget per node (design: 16 KiB).
pub const NODE_BUDGET: usize = 16 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
enum Node {
    Leaf {
        entries: Vec<(Vec<u8>, Vec<u8>)>,
    },
    Internal {
        /// (minimum key of the child subtree, child digest)
        children: Vec<(Vec<u8>, String)>,
    },
}

impl Node {
    fn encode(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(self).map_err(|_| Error::new(libc::EIO, "node encode"))
    }

    fn min_key(&self) -> Option<&[u8]> {
        match self {
            Node::Leaf { entries } => entries.first().map(|(k, _)| k.as_slice()),
            Node::Internal { children } => children.first().map(|(k, _)| k.as_slice()),
        }
    }
}

fn node_digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Minimal persistence abstraction; the production store writes to BOS and an
/// LRU memory cache, the test store counts operations to prove O(depth) costs.
#[allow(private_interfaces)]
pub trait NodeStore {
    fn put(&mut self, node: &Node) -> Result<String>;
    fn get(&self, digest: &str) -> Result<Node>;
    fn node_reads(&self) -> u64;
    fn node_writes(&self) -> u64;
}

#[derive(Default)]
pub struct MemoryStore {
    nodes: BTreeMap<String, Node>,
    reads: std::cell::Cell<u64>,
    writes: u64,
}

#[allow(private_interfaces)]
impl NodeStore for MemoryStore {
    fn put(&mut self, node: &Node) -> Result<String> {
        let bytes = node.encode()?;
        if bytes.len() > NODE_BUDGET {
            return Err(Error::new(libc::EFBIG, "node exceeds 16 KiB budget"));
        }
        let digest = node_digest(&bytes);
        if !self.nodes.contains_key(&digest) {
            self.writes += 1;
            self.nodes.insert(digest.clone(), node.clone());
        }
        Ok(digest)
    }

    fn get(&self, digest: &str) -> Result<Node> {
        self.reads.set(self.reads.get() + 1);
        self.nodes
            .get(digest)
            .cloned()
            .ok_or_else(|| Error::new(libc::ENOENT, "tree node missing"))
    }

    fn node_reads(&self) -> u64 {
        self.reads.get()
    }

    fn node_writes(&self) -> u64 {
        self.writes
    }
}

/// Pick a split point in `1..len` so both halves satisfy `NODE_BUDGET` when
/// possible (handling skewed entry sizes cleanly instead of assuming `len / 2`
/// always fits).
fn find_balanced_split<T: Clone>(
    items: &[T],
    make_node: impl Fn(Vec<T>) -> Node,
) -> Result<(Node, Node, usize)> {
    if items.len() < 2 {
        return Err(Error::new(libc::EFBIG, "single tree entry exceeds 16 KiB budget"));
    }
    let mid = items.len() / 2;
    let check = |split: usize| -> Result<Option<(Node, Node, usize)>> {
        let left = make_node(items[..split].to_vec());
        let right = make_node(items[split..].to_vec());
        if left.encode()?.len() <= NODE_BUDGET && right.encode()?.len() <= NODE_BUDGET {
            Ok(Some((left, right, split)))
        } else {
            Ok(None)
        }
    };
    if let Some(found) = check(mid)? {
        return Ok(found);
    }
    for delta in 1..items.len() {
        if let Some(split) = mid.checked_sub(delta).filter(|&s| s >= 1) {
            if let Some(found) = check(split)? {
                return Ok(found);
            }
        }
        let split = mid + delta;
        if split < items.len() {
            if let Some(found) = check(split)? {
                return Ok(found);
            }
        }
    }
    Err(Error::new(
        libc::EFBIG,
        "tree node split exceeds 16 KiB budget",
    ))
}

/// Recursive COW insert returning (new digest, optional split tail).
fn insert_at(
    store: &mut MemoryStore,
    root: &str,
    key: &[u8],
    value: &[u8],
) -> Result<(String, Option<(Vec<u8>, String)>)> {
    let node = store.get(root)?;
    match node {
        Node::Leaf { mut entries } => {
            match entries.binary_search_by(|(k, _)| k.as_slice().cmp(key)) {
                Ok(pos) => entries[pos].1 = value.to_vec(),
                Err(pos) => entries.insert(pos, (key.to_vec(), value.to_vec())),
            }
            let leaf = Node::Leaf { entries };
            if leaf.encode()?.len() <= NODE_BUDGET {
                return Ok((store.put(&leaf)?, None));
            }
            // Split into two non-empty leaves; the right leaf's first key becomes the separator.
            let Node::Leaf { entries } = leaf else { unreachable!() };
            let (left, right, split) =
                find_balanced_split(&entries, |entries| Node::Leaf { entries })?;
            let separator = entries[split].0.clone();
            let left_digest = store.put(&left)?;
            let right_digest = store.put(&right)?;
            Ok((left_digest, Some((separator, right_digest))))
        }
        Node::Internal { mut children } => {
            if children.is_empty() {
                return Err(Error::new(libc::EIO, "corrupt empty internal tree node"));
            }
            let pos = children
                .partition_point(|(sep, _)| sep.as_slice() <= key)
                .saturating_sub(1);
            let (_, child_digest) = children[pos].clone();
            let (new_child, split) = insert_at(store, &child_digest, key, value)?;
            // Keep the separator as the child's true minimum key.
            let child_min = store.get(&new_child)?.min_key().unwrap_or(&[]).to_vec();
            children[pos] = (child_min, new_child);
            if let Some((sep, right)) = split {
                children.insert(pos + 1, (sep, right));
            }
            let internal = Node::Internal { children };
            if internal.encode()?.len() <= NODE_BUDGET {
                return Ok((store.put(&internal)?, None));
            }
            let Node::Internal { children } = internal else { unreachable!() };
            let (left, right, split) =
                find_balanced_split(&children, |children| Node::Internal { children })?;
            let separator = children[split].0.clone();
            let left_digest = store.put(&left)?;
            let right_digest = store.put(&right)?;
            Ok((left_digest, Some((separator, right_digest))))
        }
    }
}

/// Insert a key into the tree rooted at `root` (None = empty tree); returns
/// the new root digest. O(depth) node reads/writes, never O(entries).
pub fn tree_insert(
    store: &mut MemoryStore,
    root: Option<&str>,
    key: &[u8],
    value: &[u8],
) -> Result<String> {
    let Some(root) = root else {
        let leaf = Node::Leaf { entries: vec![(key.to_vec(), value.to_vec())] };
        return store.put(&leaf);
    };
    let (new_root, split) = insert_at(store, root, key, value)?;
    if let Some((sep, right)) = split {
        // Use the NEW left root's minimum key, not the pre-insert `root`,
        // because inserting a key smaller than old root's min changes it.
        let left_min = sep_key(store, &new_root)?;
        let internal = Node::Internal { children: vec![(left_min, new_root), (sep, right)] };
        store.put(&internal)
    } else {
        Ok(new_root)
    }
}

fn sep_key(store: &MemoryStore, digest: &str) -> Result<Vec<u8>> {
    Ok(store.get(digest)?.min_key().unwrap_or(&[]).to_vec())
}

/// Look up a key; O(depth) reads.
pub fn tree_get(store: &MemoryStore, root: Option<&str>, key: &[u8]) -> Result<Option<Vec<u8>>> {
    let Some(mut digest) = root.map(str::to_owned) else {
        return Ok(None);
    };
    loop {
        match store.get(&digest)? {
            Node::Leaf { entries } => {
                return Ok(entries
                    .binary_search_by(|(k, _)| k.as_slice().cmp(key))
                    .ok()
                    .map(|pos| entries[pos].1.clone()));
            }
            Node::Internal { children } => {
                if children.is_empty() {
                    return Err(Error::new(libc::EIO, "corrupt empty internal tree node"));
                }
                let pos = children
                    .partition_point(|(sep, _)| sep.as_slice() <= key)
                    .saturating_sub(1);
                digest = children[pos].1.clone();
            }
        }
    }
}

/// Number of leaf entries and the tree depth (for tests and metrics).
pub fn tree_stats(store: &MemoryStore, root: Option<&str>) -> Result<(usize, usize)> {
    fn walk(store: &MemoryStore, digest: &str, depth: usize, entries: &mut usize, max: &mut usize) -> Result<()> {
        *max = (*max).max(depth);
        match store.get(digest)? {
            Node::Leaf { entries: e } => *entries += e.len(),
            Node::Internal { children } => {
                for (_, child) in children {
                    walk(store, &child, depth + 1, entries, max)?;
                }
            }
        }
        Ok(())
    }
    match root {
        None => Ok((0, 0)),
        Some(root) => {
            let mut entries = 0;
            let mut max = 0;
            walk(store, root, 0, &mut entries, &mut max)?;
            Ok((entries, max))
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NamespaceCounters {
    pub logical_bytes: u64,
    pub inodes: u64,
    pub children: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Namespace {
    pub ns_id: u64,
    pub dentry_root: Option<String>,
    pub inode_root: Option<String>,
    pub read_only: bool,
    pub generation: u64,
    pub counters: NamespaceCounters,
    /// Namespace id whose subtree this clone shares (None for the root ns).
    pub clone_of: Option<u64>,
}

#[derive(Default)]
pub struct Workspace {
    pub store: MemoryStore,
    namespaces: BTreeMap<u64, Namespace>,
    next_ns: u64,
}

impl Workspace {
    pub fn new() -> Self {
        Self { store: MemoryStore::default(), namespaces: BTreeMap::new(), next_ns: 1 }
    }

    pub fn create_root(&mut self) -> Result<u64> {
        let ns_id = self.next_id()?;
        self.namespaces.insert(
            ns_id,
            Namespace {
                ns_id,
                dentry_root: None,
                inode_root: None,
                read_only: false,
                generation: 0,
                counters: NamespaceCounters { logical_bytes: 0, inodes: 0, children: 0 },
                clone_of: None,
            },
        );
        Ok(ns_id)
    }

    fn next_id(&mut self) -> Result<u64> {
        let id = self.next_ns.max(1);
        self.next_ns = id
            .checked_add(1)
            .ok_or_else(|| Error::new(libc::ENOSPC, "namespace id space exhausted"))?;
        Ok(id)
    }

    pub fn namespace(&self, ns_id: u64) -> Result<&Namespace> {
        self.namespaces
            .get(&ns_id)
            .ok_or_else(|| Error::new(libc::ENOENT, "namespace missing"))
    }

    /// O(1) directory clone: the new namespace shares the source roots and
    /// counters; zero tree nodes are read or written.
    pub fn clone_namespace(&mut self, source: u64) -> Result<u64> {
        let src = self.namespace(source)?.clone();
        let ns_id = self.next_id()?;
        self.namespaces.insert(
            ns_id,
            Namespace {
                ns_id,
                dentry_root: src.dentry_root,
                inode_root: src.inode_root,
                read_only: false,
                generation: src.generation,
                counters: src.counters,
                clone_of: Some(source),
            },
        );
        Ok(ns_id)
    }

    /// Insert/replace one inode record in a namespace's inode tree.
    /// Path copy: O(depth) store operations regardless of tree size.
    pub fn put_inode(&mut self, ns_id: u64, inode_id: u64, record: &[u8]) -> Result<()> {
        let ns = self.namespace(ns_id)?.clone();
        if ns.read_only {
            return Err(Error::new(libc::EROFS, "namespace is read-only"));
        }
        let root = tree_insert(
            &mut self.store,
            ns.inode_root.as_deref(),
            &inode_id.to_be_bytes(),
            record,
        )?;
        let ns = self
            .namespaces
            .get_mut(&ns_id)
            .ok_or_else(|| Error::new(libc::ENOENT, "namespace missing"))?;
        ns.inode_root = Some(root);
        ns.generation += 1;
        Ok(())
    }

    pub fn get_inode(&self, ns_id: u64, inode_id: u64) -> Result<Option<Vec<u8>>> {
        let ns = self.namespace(ns_id)?;
        tree_get(&self.store, ns.inode_root.as_deref(), &inode_id.to_be_bytes())
    }

    /// Insert/replace a dentry (name -> inode id) in a namespace.
    pub fn put_dentry(&mut self, ns_id: u64, name: &[u8], inode_id: u64) -> Result<()> {
        let ns = self.namespace(ns_id)?.clone();
        if ns.read_only {
            return Err(Error::new(libc::EROFS, "namespace is read-only"));
        }
        let root = tree_insert(
            &mut self.store,
            ns.dentry_root.as_deref(),
            name,
            &inode_id.to_be_bytes(),
        )?;
        let ns = self
            .namespaces
            .get_mut(&ns_id)
            .ok_or_else(|| Error::new(libc::ENOENT, "namespace missing"))?;
        ns.dentry_root = Some(root);
        ns.generation += 1;
        Ok(())
    }

    pub fn get_dentry(&self, ns_id: u64, name: &[u8]) -> Result<Option<u64>> {
        let ns = self.namespace(ns_id)?;
        let found = tree_get(&self.store, ns.dentry_root.as_deref(), name)?;
        match found {
            None => Ok(None),
            Some(bytes) => {
                let raw: [u8; 8] = bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| Error::new(libc::EIO, "corrupt dentry inode id"))?;
                Ok(Some(u64::from_be_bytes(raw)))
            }
        }
    }

    pub fn adjust_counters(
        &mut self,
        ns_id: u64,
        logical_bytes: i64,
        inodes: i64,
        children: i64,
    ) -> Result<()> {
        let ns = self
            .namespaces
            .get_mut(&ns_id)
            .ok_or_else(|| Error::new(libc::ENOENT, "namespace missing"))?;
        ns.counters.logical_bytes = ns.counters.logical_bytes.saturating_add_signed(logical_bytes);
        ns.counters.inodes = ns.counters.inodes.saturating_add_signed(inodes);
        ns.counters.children = ns.counters.children.saturating_add_signed(children);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clone_is_o1_and_shares_roots() {
        let mut ws = Workspace::new();
        let root = ws.create_root().unwrap();
        // Build a non-trivial source: 10k dentries -> multi-level tree.
        for i in 0..10_000u64 {
            ws.put_dentry(root, format!("file-{i:05}").as_bytes(), i + 1).unwrap();
        }
        let (entries, depth) = tree_stats(&ws.store, ws.namespace(root).unwrap().dentry_root.as_deref())
            .unwrap();
        assert_eq!(entries, 10_000);
        // Root is an internal node with leaf children (depth counts edges from root).
        assert!(depth >= 1, "expected an internal root above leaves, depth={depth}");
        ws.adjust_counters(root, 1 << 30, 10_000, 10_000).unwrap();

        let reads_before = ws.store.node_reads();
        let writes_before = ws.store.node_writes();
        let clone = ws.clone_namespace(root).unwrap();
        assert_eq!(ws.store.node_reads() - reads_before, 0, "clone must read no nodes");
        assert_eq!(ws.store.node_writes() - writes_before, 0, "clone must write no nodes");
        let src = ws.namespace(root).unwrap().clone();
        let dst = ws.namespace(clone).unwrap().clone();
        assert_eq!(src.dentry_root, dst.dentry_root);
        assert_eq!(src.inode_root, dst.inode_root);
        assert_eq!(src.counters, dst.counters);
        assert_eq!(dst.clone_of, Some(root));
        // Clone reads observe the shared tree.
        assert_eq!(ws.get_dentry(clone, b"file-04242").unwrap(), Some(4243));
    }

    #[test]
    fn clone_of_clone_stays_flat() {
        let mut ws = Workspace::new();
        let mut current = ws.create_root().unwrap();
        for i in 0..2_000u64 {
            ws.put_dentry(current, format!("n{i:04}").as_bytes(), i + 1).unwrap();
        }
        let reads_before = ws.store.node_reads();
        let writes_before = ws.store.node_writes();
        for _ in 0..100 {
            current = ws.clone_namespace(current).unwrap();
        }
        assert_eq!(ws.store.node_reads() - reads_before, 0);
        assert_eq!(ws.store.node_writes() - writes_before, 0);
    }

    #[test]
    fn writes_after_clone_are_isolated() {
        let mut ws = Workspace::new();
        let root = ws.create_root().unwrap();
        ws.put_dentry(root, b"a", 10).unwrap();
        ws.put_inode(root, 10, b"record-v1").unwrap();
        let clone = ws.clone_namespace(root).unwrap();
        // Path-copy write through the clone only.
        ws.put_inode(clone, 10, b"record-v2").unwrap();
        assert_eq!(ws.get_inode(root, 10).unwrap().as_deref(), Some(&b"record-v1"[..]));
        assert_eq!(ws.get_inode(clone, 10).unwrap().as_deref(), Some(&b"record-v2"[..]));
        // Dentry update in the source must not disturb the clone.
        ws.put_dentry(root, b"a", 11).unwrap();
        assert_eq!(ws.get_dentry(root, b"a").unwrap(), Some(11));
        assert_eq!(ws.get_dentry(clone, b"a").unwrap(), Some(10));
    }

    #[test]
    fn bulk_insert_reads_back_everything_and_nodes_stay_bounded() {
        let mut ws = Workspace::new();
        let root = ws.create_root().unwrap();
        let mut expected = Vec::new();
        for i in 0..5_000u64 {
            let name = format!("entry-{i:06}");
            ws.put_dentry(root, name.as_bytes(), i).unwrap();
            expected.push((name, i));
        }
        for (name, ino) in expected {
            assert_eq!(ws.get_dentry(root, name.as_bytes()).unwrap(), Some(ino), "{name}");
        }
        // Every stored node must respect the 16 KiB budget.
        for (digest, node) in &ws.store.nodes {
            assert!(node.encode().unwrap().len() <= NODE_BUDGET, "node {digest} too large");
        }
    }

    #[test]
    fn read_only_namespaces_refuse_writes() {
        let mut ws = Workspace::new();
        let root = ws.create_root().unwrap();
        let clone = ws.clone_namespace(root).unwrap();
        ws.namespaces.get_mut(&clone).unwrap().read_only = true;
        assert_eq!(ws.put_dentry(clone, b"x", 1).unwrap_err().code, libc::EROFS);
        assert_eq!(ws.put_inode(clone, 1, b"r").unwrap_err().code, libc::EROFS);
    }

    #[test]
    fn root_split_preserves_right_branch_min_key_and_lookup() {
        let mut ws = Workspace::new();
        let root = ws.create_root().unwrap();
        // Insert keys in descending order so splits happen on the leftmost edge
        // and root splits happen repeatedly, exercising `sep_key(store, &new_root)`.
        for i in (0..4_000u64).rev() {
            let key = format!("rev-key-{i:06}");
            ws.put_dentry(root, key.as_bytes(), i + 100).unwrap();
        }
        // Interleave smaller/larger keys across split boundaries.
        for i in 0..500u64 {
            let key = format!("mid-key-{i:06}");
            ws.put_dentry(root, key.as_bytes(), i + 10_000).unwrap();
        }
        for i in 0..4_000u64 {
            let key = format!("rev-key-{i:06}");
            assert_eq!(
                ws.get_dentry(root, key.as_bytes()).unwrap(),
                Some(i + 100),
                "missing {key} after descending root splits"
            );
        }
        for i in 0..500u64 {
            let key = format!("mid-key-{i:06}");
            assert_eq!(
                ws.get_dentry(root, key.as_bytes()).unwrap(),
                Some(i + 10_000)
            );
        }
        let dentry_root = ws.namespace(root).unwrap().dentry_root.clone().unwrap();
        if let Node::Internal { children } = ws.store.get(&dentry_root).unwrap() {
            assert!(children.len() >= 2);
            for (k, child_digest) in &children {
                assert_eq!(k, &sep_key(&ws.store, child_digest).unwrap());
            }
        }
    }

    #[test]
    fn edge_cases_return_typed_errors_without_panicking() {
        // Default workspace starts at next_ns=0 and still allocates valid IDs.
        let mut ws = Workspace::default();
        let root = ws.create_root().unwrap();
        assert!(root >= 1);

        // Single entry larger than NODE_BUDGET returns EFBIG cleanly.
        let oversized = vec![b'x'; NODE_BUDGET + 1024];
        assert_eq!(
            ws.put_inode(root, 1, &oversized).unwrap_err().code,
            libc::EFBIG
        );

        // Missing namespace returns ENOENT cleanly (no unwrap panic).
        assert_eq!(
            ws.put_inode(999_999, 1, b"v").unwrap_err().code,
            libc::ENOENT
        );
        assert_eq!(
            ws.put_dentry(999_999, b"k", 1).unwrap_err().code,
            libc::ENOENT
        );
        assert_eq!(
            ws.adjust_counters(999_999, 1, 1, 1).unwrap_err().code,
            libc::ENOENT
        );

        // Corrupt non-8-byte dentry value returns EIO cleanly (no slice panic).
        let corrupt_root = tree_insert(&mut ws.store, None, b"bad", b"short").unwrap();
        ws.namespaces.get_mut(&root).unwrap().dentry_root = Some(corrupt_root);
        assert_eq!(
            ws.get_dentry(root, b"bad").unwrap_err().code,
            libc::EIO
        );
    }
}
