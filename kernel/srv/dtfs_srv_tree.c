// SPDX-License-Identifier: GPL-2.0-only
/*
 * DTFS kernel-side COW extent tree, snapshots and O(1) clone (M3).
 *
 * Per-inode copy-on-write extent map.  Logical extents of a configurable
 * granularity (module parameter tree_gran, 4 KiB..1 MiB, default 256 KiB)
 * map extent index -> content-addressed chunk id (dtfs_srv_chunk.h).
 *
 * The map is a 16-way sparse radix tree.  Every node carries a refcount and
 * is immutable while shared: dts_tree_clone() is a root refcount bump, and a
 * write copies only the path from the root down to the touched extent;
 * nodes reached over a private (refcount 1) path are updated in place.
 * Leaf slots hold chunk references (dts_chunk_retain/dts_chunk_put); when a
 * node's last reference goes away the whole subtree below it is released
 * and its chunks are put.
 *
 * Callers hold inode->lock (dtfs_srv_file.c).  The tree keeps its own
 * spinlock for the short root-pointer/refcount sections only; chunk I/O and
 * allocations happen outside of it.
 *
 * dts_tree_write() and dts_tree_truncate() maintain inode->size (the
 * logical EOF used by dts_tree_read()); dts_tree_clone() copies it to the
 * clone.  A shrinking dts_tree_truncate() applies the logical size first and
 * then releases the dropped extents, so an allocation failure can only defer
 * physical release, never expose stale bytes: reads clamp to inode->size and
 * write read-modify-write clamps the bytes it trusts from a chunk to the
 * current EOF.
 */
#define pr_fmt(fmt) "dtfs_srv: " fmt

#include <linux/bitops.h>
#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/log2.h>
#include <linux/module.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>

#include "dtfs_srv.h"
#include "dtfs_srv_chunk.h"
#include "dtfs_srv_tree.h"
#include "dtfs_srv_control.h"

#define DTS_TREE_SHIFT		4U
/* 4 KiB granularity gives at most a 32-bit extent index (DTS_MAX_FILE_SIZE). */

#define DTS_GRAN_MIN		4096U
#define DTS_GRAN_MAX		(1U << 20)
#define DTS_GRAN_DEFAULT	(256U << 10)

struct dts_tnode {
	refcount_t refs;
	u8 level;		/* 0 = leaf, root = height - 1 */
	union {
		struct dts_tnode *child[DTS_TREE_FANOUT];
		u64 cid[DTS_TREE_FANOUT];	/* 0 = hole */
	} u;
};

struct dts_tree {
	spinlock_t lock;	/* protects root/single_cid and height */
	union {
		struct dts_tnode *root;	/* height >= 1: NULL = empty */
		u64 single_cid;		/* height == 0: extent 0 cid */
	};
	u8 height;
};

static unsigned int dts_param_gran = DTS_GRAN_DEFAULT;
module_param_named(tree_gran, dts_param_gran, uint, 0444);
MODULE_PARM_DESC(tree_gran,
		 "COW extent granularity in bytes (power of two, 4096..1048576, default 262144)");

/*
 * Hard cap on the memory the extent trees themselves occupy (dts_tree plus
 * every dts_tnode): these allocations used to escape the memory budget, so a
 * namespace storm could exhaust node RAM even when max_bytes held.  0 =
 * unlimited (not recommended; the cap is charged in addition to max_bytes,
 * which continues to cover inode/dirent/handle/chunk metadata).
 */
static unsigned long dts_tree_bytes_cap = 256ULL << 20;
module_param_named(tree_bytes, dts_tree_bytes_cap, ulong, 0444);
MODULE_PARM_DESC(tree_bytes,
		 "hard cap for extent-tree node memory in bytes (default 256MiB, 0 = unlimited)");

static atomic64_t dts_tree_budget_used = ATOMIC64_INIT(0);

/*
 * A10-C1: per-extent write buffer bounds.
 *
 * A partial-granule write used to pay a full-granule read-modify-write (read
 * the old chunk, zero-fill, overlay, sha256 and store a new chunk): the A10-C1
 * window measured ~102x copy amplification on 4 KiB random writes.  Partial
 * writes now collect in granule-sized buffers and the granule is COW'd into
 * the content-addressed store once - when it becomes fully covered by writes,
 * when it is evicted under these caps, or when a barrier (overlapping read,
 * truncate, clone, snapshot capture, state export) needs the tree current.
 *
 * wbuf_bytes bounds the live buffer memory globally; the default (256 MiB)
 * holds 1024 granules at the default 256 KiB granularity.  wbuf_inode_bytes
 * bounds one inode's share (default 16 MiB = 64 granules), so ~16 concurrent
 * writer files divide the global cap evenly instead of one hot file eating
 * it.  Both are runtime writable for A/B measurements; 0 disables sub-chunk
 * buffering globally (the legacy RMW path) or removes the per-inode cap.
 * Admission failure is never an error: that extent falls back to the legacy
 * full-granule RMW.
 */
static unsigned long dts_wbuf_cap = 256UL << 20;
module_param_named(wbuf_bytes, dts_wbuf_cap, ulong, 0644);
MODULE_PARM_DESC(wbuf_bytes,
		 "global per-extent write-buffer cap in bytes (default 256MiB; 0 disables sub-chunk write buffering)");

static unsigned long dts_wbuf_inode_cap = 16UL << 20;
module_param_named(wbuf_inode_bytes, dts_wbuf_inode_cap, ulong, 0644);
MODULE_PARM_DESC(wbuf_inode_bytes,
		 "per-inode write-buffer cap in bytes (default 16MiB; 0 = no per-inode cap)");

/* Live buffer memory / buffer count (gauges; admission and /proc stats). */
static atomic64_t dts_wbuf_used = ATOMIC64_INIT(0);
static atomic64_t dts_wbuf_live = ATOMIC64_INIT(0);

/*
 * Charge one tree-structure allocation.  A failed charge is reported as
 * -EBUSY so the write path can backpressure instead of overcommitting; the
 * caller treats it exactly like an allocation failure.
 */
static int dts_tree_charge(u64 bytes)
{
	if (!dts_tree_bytes_cap)
		return 0;
	if (atomic64_add_return(bytes, &dts_tree_budget_used) >
	    (s64)dts_tree_bytes_cap) {
		atomic64_sub(bytes, &dts_tree_budget_used);
		return -EBUSY;
	}
	return 0;
}

static void dts_tree_uncharge(u64 bytes)
{
	if (dts_tree_bytes_cap)
		atomic64_sub(bytes, &dts_tree_budget_used);
}

static bool dts_param_selftest;
module_param_named(tree_selftest, dts_param_selftest, bool, 0444);
MODULE_PARM_DESC(tree_selftest,
		 "run the COW extent tree selftest at load (fails the load on mismatch)");

static unsigned int dts_gran_shift;
static u8 dts_height;
static bool dts_tree_ready;

/* Observability and leak checks (dts_tree_stat_nodes/bytes). */
static atomic64_t dts_nodes_live;
static atomic64_t dts_nodes_bytes;
/* Chunk references owned by tree slots; must reach zero when all trees go. */
static atomic64_t dts_cids_live;

static void dts_tree_configure(void)
{
	unsigned int gran = dts_param_gran;

	if (gran < DTS_GRAN_MIN || gran > DTS_GRAN_MAX || !is_power_of_2(gran)) {
		pr_warn("tree_gran=%u invalid (power of two in 4KiB..1MiB), using %u\n",
			gran, (unsigned int)DTS_GRAN_DEFAULT);
		gran = DTS_GRAN_DEFAULT;
	}
	dts_gran_shift = ilog2(gran);
	dts_height = (u8)DIV_ROUND_UP(fls64((DTS_MAX_FILE_SIZE - 1) >>
					    dts_gran_shift),
				      DTS_TREE_SHIFT);
}

int dts_tree_init(void)
{
	dts_tree_configure();
	if (!dts_height || dts_height > DTS_TREE_MAX_HEIGHT) {
		pr_err("unsupported COW tree height %u\n", dts_height);
		return -EINVAL;
	}
	atomic64_set(&dts_nodes_live, 0);
	atomic64_set(&dts_nodes_bytes, 0);
	atomic64_set(&dts_cids_live, 0);
	atomic64_set(&dts_wbuf_used, 0);
	atomic64_set(&dts_wbuf_live, 0);
	dts_tree_ready = true;
	pr_info("COW extent tree ready: gran=%uKiB height=%u\n",
		(1U << dts_gran_shift) >> 10, dts_height);
	if (dts_param_selftest) {
		int ret = dts_tree_selftest();

		if (ret) {
			dts_tree_ready = false;
			return ret;
		}
	}
	return 0;
}

void dts_tree_exit(void)
{
	struct dts_inode *inode;
	unsigned long index = 0;

	if (!dts_tree_ready)
		return;
	/*
	 * Module teardown runs this before dts_chunk_exit() and before the
	 * namespace drops its inodes (dts_ns_exit()), so release every tree
	 * still attached to a live inode here while the chunk store is up.
	 * A later dts_tree_put() on these inodes finds inode->tree == NULL.
	 */
	xa_for_each(&dtfs_srv.inodes, index, inode)
		dts_tree_put(inode);
	if (atomic64_read(&dts_wbuf_used))
		pr_warn("dtfs_srv: write-buffer leak at exit: %lld bytes, %lld buffers\n",
			(long long)atomic64_read(&dts_wbuf_used),
			(long long)atomic64_read(&dts_wbuf_live));
	if (atomic64_read(&dts_nodes_live) || atomic64_read(&dts_cids_live))
		pr_warn("COW tree leak at exit: %lld nodes, %lld bytes, %lld chunk refs\n",
			(long long)atomic64_read(&dts_nodes_live),
			(long long)atomic64_read(&dts_nodes_bytes),
			(long long)atomic64_read(&dts_cids_live));
	dts_tree_ready = false;
}

static struct dts_tnode *dts_root_snapshot(struct dts_tree *tree)
{
	struct dts_tnode *root;
	unsigned long flags;

	if (!tree)
		return NULL;
	spin_lock_irqsave(&tree->lock, flags);
	root = tree->root;
	spin_unlock_irqrestore(&tree->lock, flags);
	return root;
}

static void dts_root_publish(struct dts_tree *tree, struct dts_tnode *root)
{
	unsigned long flags;

	spin_lock_irqsave(&tree->lock, flags);
	tree->root = root;
	spin_unlock_irqrestore(&tree->lock, flags);
}

/* D1 (ledger 2026-11-18): a tree-budget rejection must stay a retryable
 * -EBUSY all the way to the wire; only a true allocation failure is
 * -ENOMEM.  `err_out` carries the distinction because NULL alone loses it. */
static unsigned long dts_tree_watermark_warned;

/* D1 收尾：树预算拒绝的专属计数（容量型 EBUSY，与真实 ENOMEM 分开记账），
 * 由 /proc/dtfs-srv/stats 的 tree_gate 行与控制面 stat id 导出。 */
static atomic64_t dts_tree_gate_rejects;

/* Watermark alarm (D1): once the extent-tree budget crosses 90% of its cap,
 * say so once per crossing so the watchdog and a stats reader can see
 * trouble before writes start backing off with -EBUSY.  Re-arms after the
 * budget recovers below 80%.  `dts_tree_stat_warned()` exports the latch. */
static void dts_tree_watermark_check(void)
{
	s64 used;

	if (!dts_tree_bytes_cap)
		return;
	used = atomic64_read(&dts_tree_budget_used);
	if (!READ_ONCE(dts_tree_watermark_warned)) {
		if (used * 10 >= (s64)dts_tree_bytes_cap * 9) {
			WRITE_ONCE(dts_tree_watermark_warned, 1);
			pr_warn("dtfs_srv: extent-tree budget watermark reached: used=%lld cap=%lu (writes will backpressure with EBUSY) op=%u target=%llu\n",
				used, dts_tree_bytes_cap,
				dts_bp_op(), dts_bp_target());
			/* D1 收尾：水位快照事件（携带当前 used；订阅方按需回读
			 * /proc 或 GET_STATS 取 cap/used 全量）。 */
			dts_control_notify(DTFS_SRV_EVENT_TREE_WATERMARK,
					   (u64)used);
		}
	} else if (used * 10 < (s64)dts_tree_bytes_cap * 8) {
		WRITE_ONCE(dts_tree_watermark_warned, 0);
	}
}

static struct dts_tnode *dts_node_alloc_err(u8 level, int *err_out)
{
	struct dts_tnode *node;
	int ret;

	ret = dts_tree_charge(sizeof(struct dts_tnode));
	dts_tree_watermark_check();
	if (ret) {
		atomic64_inc(&dts_tree_gate_rejects);
		if (err_out)
			*err_out = -EBUSY;
		return NULL;
	}
	node = kzalloc(sizeof(*node), GFP_KERNEL);
	if (!node) {
		dts_tree_uncharge(sizeof(struct dts_tnode));
		if (err_out)
			*err_out = -ENOMEM;
		return NULL;
	}
	if (err_out)
		*err_out = 0;
	refcount_set(&node->refs, 1);
	node->level = level;
	atomic64_inc(&dts_nodes_live);
	atomic64_add(sizeof(*node), &dts_nodes_bytes);
	return node;
}

static void dts_node_free(struct dts_tnode *node)
{
	atomic64_dec(&dts_nodes_live);
	atomic64_sub(sizeof(*node), &dts_nodes_bytes);
	dts_tree_uncharge(sizeof(struct dts_tnode));
	kfree(node);
}

static void dts_cid_release(u64 cid)
{
	atomic64_dec(&dts_cids_live);
	dts_chunk_put(cid);
}

/* Drop one reference; the last one releases the subtree and its chunks. */
static void dts_node_release(struct dts_tnode *node)
{
	u32 i;

	if (!node)
		return;
	if (!refcount_dec_and_test(&node->refs))
		return;
	if (node->level) {
		for (i = 0; i < DTS_TREE_FANOUT; i++)
			dts_node_release(node->u.child[i]);
	} else {
		for (i = 0; i < DTS_TREE_FANOUT; i++)
			if (node->u.cid[i])
				dts_cid_release(node->u.cid[i]);
	}
	dts_node_free(node);
}

/*
 * Copy a node reached through a shared path.  The copy owns one reference
 * per populated slot (children are refcounted, chunks are retained), so
 * releasing either copy later is exact.
 */
static struct dts_tnode *dts_node_copy(const struct dts_tnode *old)
{
	int err = 0;
	struct dts_tnode *node = dts_node_alloc_err(old->level, &err);
	u32 i;

	if (!node)
		return ERR_PTR(err ? err : -ENOMEM);
	if (old->level) {
		for (i = 0; i < DTS_TREE_FANOUT; i++) {
			struct dts_tnode *child = old->u.child[i];

			if (!child)
				continue;
			refcount_inc(&child->refs);
			node->u.child[i] = child;
		}
	} else {
		for (i = 0; i < DTS_TREE_FANOUT; i++) {
			u64 cid = old->u.cid[i];
			u32 j;

			if (!cid)
				continue;
			if (dts_chunk_retain(cid)) {
				for (j = 0; j < i; j++)
					if (node->u.cid[j])
						dts_cid_release(node->u.cid[j]);
				dts_node_free(node);
				return ERR_PTR(-EIO);
			}
			node->u.cid[i] = cid;
			atomic64_inc(&dts_cids_live);
		}
	}
	return node;
}

/*
 * Replace the extent at @idx with @cid, copying every shared node on the
 * path from @node (the subtree root, one reference held by the caller) down.
 *
 * On success the returned node takes over the caller's reference and the
 * caller's reference on @cid; the replaced slot's old chunk reference is
 * dropped exactly once.  When the slot already maps @cid (content-addressed
 * dedup) the extra reference is dropped and the node stays as it is.
 * On error nothing is changed and the caller still owns both references.
 */
static struct dts_tnode *dts_set_at(struct dts_tnode *node, u8 level, u64 idx,
				    u64 cid)
{
	u32 slot = (u32)((idx >> (level * DTS_TREE_SHIFT)) &
			 (DTS_TREE_FANOUT - 1));
	struct dts_tnode *orig = node;
	struct dts_tnode *copy = NULL;
	struct dts_tnode *child, *newchild;

	if (!node) {
		int err = 0;

		node = dts_node_alloc_err(level, &err);
		if (!node)
			return ERR_PTR(err ? err : -ENOMEM);
	} else if (refcount_read(&node->refs) > 1) {
		copy = dts_node_copy(node);
		if (IS_ERR(copy))
			return copy;
		node = copy;
	}
	/* From here on @node is private to this call. */
	if (level == 0) {
		u64 old = node->u.cid[slot];

		if (old == cid) {
			dts_chunk_put(cid);
		} else {
			node->u.cid[slot] = cid;
			atomic64_inc(&dts_cids_live);
			if (old)
				dts_cid_release(old);
		}
	} else {
		child = node->u.child[slot];
		newchild = dts_set_at(child, level - 1, idx, cid);
		if (IS_ERR(newchild)) {
			if (copy)
				dts_node_release(copy);
			else if (!orig)
				dts_node_release(node);
			return newchild;
		}
		if (newchild != child)
			node->u.child[slot] = newchild;
	}
	if (copy && orig)
		dts_node_release(orig);
	return node;
}

static int dts_tree_promote_zero(struct dts_tree *tree)
{
	struct dts_tnode *leaf = NULL;
	unsigned long flags;
	u64 scid;
	int err = 0;

	if (tree->height > 0)
		return 0;
	scid = tree->single_cid;
	if (scid) {
		leaf = dts_node_alloc_err(0, &err);
		if (!leaf)
			return err ? err : -ENOMEM;
		leaf->u.cid[0] = scid;
	}
	spin_lock_irqsave(&tree->lock, flags);
	tree->root = leaf;
	tree->height = 1;
	spin_unlock_irqrestore(&tree->lock, flags);
	return 0;
}

static int dts_tree_grow_to(struct dts_tree *tree, u8 need_h)
{
	unsigned long flags;
	int ret;

	if (need_h > dts_height)
		need_h = dts_height;
	if (!need_h)
		return 0;
	if (tree->height == 0) {
		ret = dts_tree_promote_zero(tree);
		if (ret)
			return ret;
	}
	while (tree->height < need_h) {
		struct dts_tnode *up;
		int err = 0;

		if (!tree->root) {
			spin_lock_irqsave(&tree->lock, flags);
			tree->height = need_h;
			spin_unlock_irqrestore(&tree->lock, flags);
			break;
		}
		up = dts_node_alloc_err(tree->height, &err);
		if (!up)
			return err ? err : -ENOMEM;
		up->u.child[0] = tree->root;
		spin_lock_irqsave(&tree->lock, flags);
		tree->root = up;
		tree->height++;
		spin_unlock_irqrestore(&tree->lock, flags);
	}
	return 0;
}

static int dts_tree_set_extent(struct dts_tree *tree, u64 idx, u64 cid)
{
	struct dts_tnode *root, *newroot;
	unsigned long flags;
	u8 need_h = 1;
	int ret;

	if (tree->height == 0 && idx == 0) {
		u64 old;

		spin_lock_irqsave(&tree->lock, flags);
		old = tree->single_cid;
		if (old == cid) {
			spin_unlock_irqrestore(&tree->lock, flags);
			dts_chunk_put(cid);
			return 0;
		}
		tree->single_cid = cid;
		spin_unlock_irqrestore(&tree->lock, flags);
		atomic64_inc(&dts_cids_live);
		if (old)
			dts_cid_release(old);
		return 0;
	}
	while (need_h < dts_height && (idx >> (need_h * DTS_TREE_SHIFT)) != 0)
		need_h++;
	ret = dts_tree_grow_to(tree, need_h);
	if (ret)
		return ret;
	root = dts_root_snapshot(tree);
	newroot = dts_set_at(root, tree->height - 1, idx, cid);
	if (IS_ERR(newroot))
		return PTR_ERR(newroot);
	dts_root_publish(tree, newroot);
	return 0;
}

/* ---------------- A10-C1 per-extent write buffer ----------------
 *
 * See the module-parameter block above for the admission model.  A buffer is
 * one granule image of [0, chunk_len): the create-time load reads the old
 * chunk once (clamped to the trusted EOF, exactly like the legacy RMW), and
 * every partial write afterwards is a memcpy into it.  Coverage is tracked at
 * DTS_WBUF_SECTOR granularity; a write marks only the sectors it fully
 * covers, and "complete" means every sector below chunk_len (plus the partial
 * tail sector, when chunk_len is not sector aligned) has been covered by
 * writes.  A complete granule - or an evicted/barrier-flushed one - is stored
 * through the ordinary content identity pass, so sha256/xxh64 and dedup
 * semantics are those of a full-granule store.
 *
 * Every helper below requires inode->lock (the file-data lock) and is called
 * only from the tree read/write/truncate paths and from the barrier helpers.
 */
#define DTS_WBUF_SECTOR		DTS_GRAN_MIN	/* 4 KiB coverage unit */
#define DTS_WBUF_SECTORS_MAX	(DTS_GRAN_MAX / DTS_WBUF_SECTOR)

struct dts_wbuf {
	struct list_head node;	/* inode->u.reg.wbufs; head = most recent */
	u64 idx;		/* extent index */
	u32 chunk_len;		/* valid image bytes: [0, chunk_len) */
	u32 tail_done_len;	/* chunk_len whose partial tail a write covered */
	u8 *data;		/* kvzalloc(gran) granule image; zero = hole */
	DECLARE_BITMAP(covered, DTS_WBUF_SECTORS_MAX);
};

static struct dts_wbuf *dts_wbuf_find(struct dts_inode *inode, u64 idx)
{
	struct dts_wbuf *w;

	if (!inode->u.reg.wbuf_count)
		return NULL;
	list_for_each_entry(w, &inode->u.reg.wbufs, node) {
		if (w->idx == idx)
			return w;
	}
	return NULL;
}

/* Admit @bytes into the global cap.  Returns true when the charge landed. */
static bool dts_wbuf_charge(u64 bytes)
{
	unsigned long cap = READ_ONCE(dts_wbuf_cap);

	if (!cap)
		return false;
	if (atomic64_add_return((s64)bytes, &dts_wbuf_used) > (s64)cap) {
		atomic64_sub((s64)bytes, &dts_wbuf_used);
		return false;
	}
	return true;
}

static void dts_wbuf_uncharge(u64 bytes)
{
	atomic64_sub((s64)bytes, &dts_wbuf_used);
}

static void dts_wbuf_free(struct dts_inode *inode, struct dts_wbuf *w)
{
	u64 bytes = 1ULL << dts_gran_shift;

	list_del(&w->node);
	inode->u.reg.wbuf_count--;
	inode->u.reg.wbuf_bytes -= bytes;
	dts_wbuf_uncharge(bytes);
	atomic64_dec(&dts_wbuf_live);
	kvfree(w->data);
	kfree(w);
}

/* Drop one buffer whose content is superseded (no store needed). */
static void dts_wbuf_drop(struct dts_inode *inode, struct dts_wbuf *w)
{
	atomic64_inc(&dtfs_srv.stats.wbuf_discards);
	dts_wbuf_free(inode, w);
}

/* Discard every buffer without storing (inode teardown: the data dies with
 * it, exactly like an unflushed page cache). */
static void dts_wbuf_discard_all(struct dts_inode *inode)
{
	struct dts_wbuf *w, *tmp;

	if (!inode->u.reg.wbuf_count)
		return;
	list_for_each_entry_safe(w, tmp, &inode->u.reg.wbufs, node)
		dts_wbuf_drop(inode, w);
}

/*
 * COW one buffered extent into the store and publish its cid.  The buffer is
 * a complete granule image, so no read is needed here and the content
 * identity pass sees the final bytes exactly once.  On failure the buffer
 * stays in place (never publish half a granule); the caller propagates the
 * retryable error.
 */
static int dts_wbuf_flush_locked(struct dts_inode *inode, struct dts_wbuf *w,
				 bool evicted)
{
	struct dts_tree *tree = inode->tree;
	u64 cid;
	int cerr = 0, sret;

	if (!tree)
		return -EIO;
	cid = dts_chunk_store_err(w->data, w->chunk_len, &cerr);
	if (!cid)
		return cerr ? cerr : -EIO;
	sret = dts_tree_set_extent(tree, w->idx, cid);
	if (sret) {
		dts_chunk_put(cid);
		return sret;
	}
	/* The incremental export stream reads extents at emission time, and
	 * dts_export_group_done() only re-queues an inode whose generation moved
	 * while its group was being emitted.  A flush publishes output-visible
	 * state long after the write's own generation bump, so it must bump the
	 * generation itself (a monotonic content-version counter: extra bumps
	 * only make cache/digest preconditions stricter) and re-queue the
	 * inode for a group carrying the new extent. */
	inode->generation++;
	dts_export_mark(inode);
	atomic64_inc(&dtfs_srv.stats.wbuf_flushes);
	atomic64_add(w->chunk_len, &dtfs_srv.stats.wbuf_flushed_bytes);
	if (evicted) {
		atomic64_inc(&dtfs_srv.stats.wbuf_evictions);
		atomic64_add(w->chunk_len, &dtfs_srv.stats.wbuf_evicted_bytes);
	}
	dts_wbuf_free(inode, w);
	return 0;
}

/* Evict (flush) the least recently touched buffer of @inode.  Returns
 * -ENOENT when the inode holds none, otherwise the flush error. */
static int dts_wbuf_evict_one(struct dts_inode *inode)
{
	struct dts_wbuf *w;

	if (!inode->u.reg.wbuf_count)
		return -ENOENT;
	w = list_last_entry(&inode->u.reg.wbufs, struct dts_wbuf, node);
	return dts_wbuf_flush_locked(inode, w, true);
}

/* Create and load one buffer.  Returns the buffer, NULL when admission or an
 * allocation refused it (the caller falls back to the legacy RMW for that
 * extent), or an ERR_PTR for a hard data-path error (old-chunk read). */
static struct dts_wbuf *dts_wbuf_create(struct dts_inode *inode, u64 idx,
					u32 chunk_len, u64 old_cid,
					u32 trusted, int *err)
{
	u64 gran = 1ULL << dts_gran_shift;
	unsigned long icap = READ_ONCE(dts_wbuf_inode_cap);
	struct dts_wbuf *w;
	u32 have = 0;
	int ret;

	*err = 0;
	if (!READ_ONCE(dts_wbuf_cap))
		return NULL;
	if (icap && inode->u.reg.wbuf_bytes + gran > icap) {
		if (dts_wbuf_evict_one(inode)) {
			atomic64_inc(&dtfs_srv.stats.wbuf_fallbacks);
			return NULL;
		}
	}
	if (!dts_wbuf_charge(gran)) {
		/* Global cap: make room from this inode when possible. */
		if (dts_wbuf_evict_one(inode) || !dts_wbuf_charge(gran)) {
			atomic64_inc(&dtfs_srv.stats.wbuf_fallbacks);
			return NULL;
		}
	}
	w = kzalloc(sizeof(*w), GFP_KERNEL);
	if (!w) {
		dts_wbuf_uncharge(gran);
		return NULL;
	}
	w->data = kvzalloc(gran, GFP_KERNEL);
	if (!w->data) {
		kfree(w);
		dts_wbuf_uncharge(gran);
		return NULL;
	}
	w->idx = idx;
	w->chunk_len = chunk_len;
	INIT_LIST_HEAD(&w->node);

	/* Load the old granule once.  Bytes at or past the trusted EOF are holes
	 * (never resurrected from a chunk that outlived a truncated tail); the
	 * kvzalloc zeroes cover everything the read does not. */
	if (old_cid && trusted) {
		ret = dts_chunk_read(old_cid, 0, chunk_len, w->data, &have);
		if (ret) {
			kvfree(w->data);
			kfree(w);
			dts_wbuf_uncharge(gran);
			*err = ret;
			return ERR_PTR(ret);
		}
		if (have > chunk_len)
			have = chunk_len;
		dts_memcopy_account(&dtfs_srv.stats.memcopy_bytes_rmw,
				    &dtfs_srv.stats.memcopy_ops_rmw, have);
		if (have > trusted) {
			memset(w->data + trusted, 0, have - trusted);
			dts_memcopy_account(&dtfs_srv.stats.memcopy_bytes_rmw,
					    &dtfs_srv.stats.memcopy_ops_rmw,
					    have - trusted);
			have = trusted;
		}
		atomic64_inc(&dtfs_srv.stats.wbuf_loads);
		atomic64_add(have, &dtfs_srv.stats.wbuf_load_bytes);
	}
	list_add(&w->node, &inode->u.reg.wbufs);
	inode->u.reg.wbuf_count++;
	inode->u.reg.wbuf_bytes += gran;
	atomic64_inc(&dts_wbuf_live);
	return w;
}

/* Mark the sectors a write fully covered; remember a write that reached the
 * partial tail sector of the current chunk_len. */
static void dts_wbuf_mark(struct dts_wbuf *w, u32 in_off, u32 n)
{
	u32 end = in_off + n;
	u32 first = DIV_ROUND_UP(in_off, DTS_WBUF_SECTOR);
	u32 last = end / DTS_WBUF_SECTOR;
	u32 s;

	for (s = first; s < last && s < DTS_WBUF_SECTORS_MAX; s++)
		__set_bit(s, w->covered);
	if (end == w->chunk_len && end % DTS_WBUF_SECTOR) {
		u32 tail_start = end - end % DTS_WBUF_SECTOR;

		if (in_off <= tail_start)
			w->tail_done_len = w->chunk_len;
	}
}

/* True when every byte of the granule image was written by a buffered write
 * (a partial tail sector counts only when one write covered it whole). */
static bool dts_wbuf_complete(const struct dts_wbuf *w)
{
	u32 nsec = w->chunk_len / DTS_WBUF_SECTOR;
	u32 s;

	if (w->chunk_len % DTS_WBUF_SECTOR) {
		if (w->tail_done_len != w->chunk_len)
			return false;
	} else if (!nsec) {
		return false;
	}
	for (s = 0; s < nsec && s < DTS_WBUF_SECTORS_MAX; s++)
		if (!test_bit(s, w->covered))
			return false;
	return true;
}

/* Flush every buffer covering extents [first, last] (inclusive). */
static int dts_wbuf_flush_range(struct dts_inode *inode, u64 first, u64 last)
{
	struct dts_wbuf *w, *tmp;
	int ret;

	if (!inode->u.reg.wbuf_count)
		return 0;
	list_for_each_entry_safe(w, tmp, &inode->u.reg.wbufs, node) {
		if (w->idx < first || w->idx > last)
			continue;
		ret = dts_wbuf_flush_locked(inode, w, false);
		if (ret)
			return ret;
	}
	return 0;
}

int dts_tree_flush_wbufs(struct dts_inode *inode)
{
	if (!inode || inode->kind != DTS_KIND_REG)
		return 0;
	return dts_wbuf_flush_range(inode, 0, U64_MAX);
}

u64 dts_tree_wbuf_bytes_used(void)
{
	return (u64)atomic64_read(&dts_wbuf_used);
}

u64 dts_tree_wbuf_buffers_live(void)
{
	return (u64)atomic64_read(&dts_wbuf_live);
}

u64 dts_tree_wbuf_cap(void)
{
	return READ_ONCE(dts_wbuf_cap);
}

u64 dts_tree_wbuf_inode_cap(void)
{
	return READ_ONCE(dts_wbuf_inode_cap);
}

static u64 dts_lookup(struct dts_tree *tree, u64 idx)
{
	struct dts_tnode *node;
	unsigned long flags;
	u8 h;
	int level;

	if (!tree)
		return 0;
	spin_lock_irqsave(&tree->lock, flags);
	h = tree->height;
	if (h == 0) {
		u64 scid = (idx == 0) ? tree->single_cid : 0;

		spin_unlock_irqrestore(&tree->lock, flags);
		return scid;
	}
	node = tree->root;
	spin_unlock_irqrestore(&tree->lock, flags);
	if (!node)
		return 0;
	if (h < DTS_TREE_MAX_HEIGHT &&
	    (idx >> (h * DTS_TREE_SHIFT)) != 0)
		return 0;
	for (level = (int)h - 1; level > 0; level--) {
		node = node->u.child[(idx >> (level * DTS_TREE_SHIFT)) &
				     (DTS_TREE_FANOUT - 1)];
		if (!node)
			return 0;
	}
	return node->u.cid[idx & (DTS_TREE_FANOUT - 1)];
}

static int dts_tree_ensure(struct dts_inode *inode)
{
	return inode->tree ? 0 : dts_tree_create(inode);
}

int dts_tree_create(struct dts_inode *inode)
{
	struct dts_tree *tree;
	int ret;

	if (inode->tree)
		return 0;
	if (!dts_tree_ready) {
		dts_tree_configure();
		if (!dts_height || dts_height > DTS_TREE_MAX_HEIGHT)
			return -EINVAL;
	}
	ret = dts_tree_charge(sizeof(*tree));
	if (ret) {
		atomic64_inc(&dts_tree_gate_rejects);
		dts_tree_watermark_check();
		return ret;
	}
	tree = kzalloc(sizeof(*tree), GFP_KERNEL);
	if (!tree) {
		dts_tree_uncharge(sizeof(*tree));
		return -ENOMEM;
	}
	spin_lock_init(&tree->lock);
	tree->height = 0;
	inode->tree = tree;
	/* A10-C1: a fresh tree starts with no buffered extents.  Teardown
	 * (dts_tree_put) discards any left, so re-creating a tree never
	 * inherits stale buffers. */
	INIT_LIST_HEAD(&inode->u.reg.wbufs);
	inode->u.reg.wbuf_count = 0;
	inode->u.reg.wbuf_bytes = 0;
	return 0;
}

int dts_tree_read(struct dts_inode *inode, u64 off, u32 len, u8 *out,
		  u32 *out_len)
{
	struct dts_tree *tree = inode->tree;
	u64 gran = 1ULL << dts_gran_shift;
	u64 avail, end;
	u32 done = 0;
	int ret = 0;

	*out_len = 0;
	if (!len || off >= inode->size)
		return 0;
	avail = min_t(u64, inode->size - off, len);
	end = off + avail;

	while (off < end) {
		u64 idx = off >> dts_gran_shift;
		u64 base = idx << dts_gran_shift;
		u32 in_off = (u32)(off - base);
		u32 n = (u32)min_t(u64, end - off, gran - in_off);
		struct dts_wbuf *w = dts_wbuf_find(inode, idx);
		u64 cid;

		/* A10-C1: a read of a buffered extent COWs it first (the tree is
		 * the read source of truth).  If that flush hits transient
		 * pressure the buffer is still a complete granule image, so the
		 * read is served from it instead of failing. */
		if (w) {
			int fret = dts_wbuf_flush_locked(inode, w, false);

			if (fret) {
				memcpy(out + done, w->data + in_off, n);
				dts_memcopy_account(
					&dtfs_srv.stats.memcopy_bytes_reply,
					&dtfs_srv.stats.memcopy_ops_reply, n);
				done += n;
				off += n;
				continue;
			}
		}
		cid = dts_lookup(tree, idx);
		if (!cid) {
			memset(out + done, 0, n);
		} else {
			u32 got = 0;

			ret = dts_chunk_read(cid, in_off, n, out + done, &got);
			if (ret == -ERANGE) {
				/* Chunk ends before this offset (a hole grew past
				 * a short chunk): the rest reads as zeros. */
				ret = 0;
				got = 0;
			}
			if (ret)
				break;
			if (got > n)
				got = n;
			if (got < n)
				memset(out + done + got, 0, n - got);
		}
		/* A11-C3: every byte of an extent is placed into the reply
		 * buffer (chunk copy or zero-fill). */
		dts_memcopy_account(&dtfs_srv.stats.memcopy_bytes_reply,
				    &dtfs_srv.stats.memcopy_ops_reply, n);
		done += n;
		off += n;
	}
	*out_len = done;
	return ret;
}

/* Rank 11: serve a READ by pinning the backing chunk payloads instead of
 * copying them into the reply buffer.  Every extent of [off, off+avail) must
 * resolve to a memory-resident chunk that can be pinned and that covers the
 * requested sub-range; a hole, a short/evicted chunk or a pin failure returns
 * 0 and the caller falls back to dts_tree_read() (which zero-fills holes and
 * reads the disk tier).  A fully direct read returns 1 with the pins held;
 * the reply send releases them after the flush.  Inode bytes are immutable
 * chunk content, so the pinned references are stable for the whole send. */
int dts_tree_read_pinned(struct dts_inode *inode, u64 off, u32 len,
			 struct dts_chunk_pin *pins, u32 cap, u32 *npins,
			 u32 *out_len)
{
	struct dts_tree *tree = inode->tree;
	u64 gran = 1ULL << dts_gran_shift;
	u64 avail, end;
	u32 pinned = 0, done = 0;

	*out_len = 0;
	*npins = 0;
	if (!len || off >= inode->size)
		return 1;	/* empty reply: neither copy nor pin */
	avail = min_t(u64, inode->size - off, len);
	end = off + avail;
	/* A10-C1: a buffered extent is not pinnable chunk content; let the copy
	 * path (dts_tree_read) flush the overlapping buffers and serve them. */
	if (inode->u.reg.wbuf_count) {
		struct dts_wbuf *w;

		list_for_each_entry(w, &inode->u.reg.wbufs, node) {
			if (w->idx >= (off >> dts_gran_shift) &&
			    w->idx <= ((end - 1) >> dts_gran_shift))
				return 0;
		}
	}

	while (off < end) {
		u64 idx = off >> dts_gran_shift;
		u64 base = idx << dts_gran_shift;
		u32 in_off = (u32)(off - base);
		u32 n = (u32)min_t(u64, end - off, gran - in_off);
		u64 cid = dts_lookup(tree, idx);

		if (!cid || pinned >= cap)
			goto fallback;
		if (dts_chunk_pin_mem(cid, in_off, n, &pins[pinned]))
			goto fallback;
		pinned++;
		done += n;
		off += n;
	}
	*npins = pinned;
	*out_len = done;
	return 1;

fallback:
	while (pinned)
		dts_chunk_unpin_mem(&pins[--pinned]);
	return 0;
}

static struct dts_tnode *dts_prune_suffix(struct dts_tnode *node, u8 level,
					  u64 first);

/*
 * Remove every extent with index >= @first_off / gran.  Returns 0 on success
 * (including an empty tree) and a retryable error when the COW copy cannot be
 * made.  The caller holds inode->lock.
 */
static int dts_tree_drop_from(struct dts_tree *tree, u64 first_off)
{
	struct dts_tnode *root, *pruned;
	u64 first_idx = first_off >> dts_gran_shift;

	if (tree->height == 0) {
		if (first_idx == 0 && tree->single_cid) {
			unsigned long flags;
			u64 old;

			spin_lock_irqsave(&tree->lock, flags);
			old = tree->single_cid;
			tree->single_cid = 0;
			spin_unlock_irqrestore(&tree->lock, flags);
			if (old)
				dts_cid_release(old);
		}
		return 0;
	}
	root = dts_root_snapshot(tree);
	if (!root)
		return 0;
	if (tree->height < DTS_TREE_MAX_HEIGHT &&
	    (first_idx >> (tree->height * DTS_TREE_SHIFT)) != 0)
		return 0;
	pruned = dts_prune_suffix(root, tree->height - 1, first_idx);
	if (IS_ERR(pruned))
		return PTR_ERR(pruned);
	if (pruned != root)
		dts_root_publish(tree, pruned);
	return 0;
}

/*
 * Pending-truncate watermark gate (H2): growing (truncate/FALLOC/write past
 * EOF) may not expose the stale extents a failed shrink could not release.
 * Retry the release at the recorded watermark; success clears it, failure is
 * a retryable backpressure error and the size stays unchanged.
 */
static int dts_tree_settle_watermark(struct dts_inode *inode)
{
	int ret;

	if (!inode->trunc_watermark)
		return 0;
	if (!inode->tree)
		goto clear;
	ret = dts_tree_drop_from(inode->tree, inode->trunc_watermark);
	if (ret) {
		pr_warn_ratelimited("dtfs_srv: pending-truncate release still blocked (%d) at %llu\n",
				    ret, inode->trunc_watermark);
		return -EBUSY;
	}
clear:
	inode->trunc_watermark = 0;
	return 0;
}

int dts_tree_write(struct dts_inode *inode, u64 off, const u8 *data, u32 len)
{
	struct dts_tree *tree;
	u64 gran = 1ULL << dts_gran_shift;
	u64 old_size, end;
	u8 *bounce = NULL;
	u32 done = 0;
	int ret = 0;

	if (!len)
		return 0;
	end = off + len;
	if (end < off || end > DTS_MAX_FILE_SIZE)
		return -EFBIG;
	ret = dts_tree_ensure(inode);
	if (ret)
		return ret;
	tree = inode->tree;
	old_size = inode->size;
	if (inode->trunc_watermark && end > inode->trunc_watermark) {
		ret = dts_tree_settle_watermark(inode);
		if (ret)
			return ret;
	}

	while (done < len) {
		u64 cur = off + done;
		u64 idx = cur >> dts_gran_shift;
		u64 base = idx << dts_gran_shift;
		u32 in_off = (u32)(cur - base);
		u32 n = (u32)min_t(u64, (u64)len - done, gran - in_off);
		u64 new_size = max_t(u64, old_size, end);
		u32 chunk_len = (u32)min_t(u64, gran, new_size - base);
		struct dts_wbuf *superseded = NULL;
		int cerr = 0;
		u64 cid;

		if (in_off == 0 && n == chunk_len) {
			/* Full-extent write: no read-modify-write needed.  A buffered
			 * granule is superseded by this write (all its bytes lie below
			 * chunk_len; everything above stays a hole), but it may only
			 * be dropped once the replacement store has been published:
			 * if the store or the tree update fails, the acked buffered
			 * bytes must survive for the retry. */
			superseded = dts_wbuf_find(inode, idx);
			cid = dts_chunk_store_err(data + done, chunk_len, &cerr);
		} else {
			struct dts_wbuf *w = dts_wbuf_find(inode, idx);

			if (w) {
				/* Refresh LRU position. */
				list_move(&w->node, &inode->u.reg.wbufs);
			} else {
				u64 old_cid = dts_lookup(tree, idx);
				/* Bytes at or past the current EOF are holes; never
				 * resurrect them from a chunk that outlived a
				 * truncated tail.  The buffer's create-time load
				 * applies the same clamp once per granule instead of
				 * once per write. */
				u64 trusted64 = base < old_size ?
						old_size - base : 0;
				u32 trusted = (u32)min_t(u64, trusted64,
							 chunk_len);
				int werr = 0;

				w = dts_wbuf_create(inode, idx, chunk_len,
						    old_cid, trusted, &werr);
				if (IS_ERR(w)) {
					ret = PTR_ERR(w);
					break;
				}
			}
			if (w) {
				if (chunk_len > w->chunk_len)
					w->chunk_len = chunk_len;
				memcpy(w->data + in_off, data + done, n);
				dts_memcopy_account(
					&dtfs_srv.stats.memcopy_bytes_rmw,
					&dtfs_srv.stats.memcopy_ops_rmw, n);
				dts_wbuf_mark(w, in_off, n);
				atomic64_add(n,
					     &dtfs_srv.stats.wbuf_buffered_bytes);
				if (dts_wbuf_complete(w)) {
					ret = dts_wbuf_flush_locked(inode, w,
								    false);
					if (ret)
						break;
				}
				done += n;
				continue;
			}
			/* Admission refused (or buffering disabled): legacy
			 * full-granule read-modify-write. */
			{
				u64 old_cid = dts_lookup(tree, idx);
				/* Bytes at or past the current EOF are holes; never
				 * resurrect them from a chunk that outlived a
				 * truncated tail. */
				u64 trusted = base < old_size ?
						old_size - base : 0;
				u32 have = 0;

				if (!bounce) {
					bounce = kvmalloc(gran, GFP_KERNEL);
					if (!bounce) {
						ret = -ENOMEM;
						break;
					}
				}
				memset(bounce, 0, chunk_len);
				dts_memcopy_account(
					&dtfs_srv.stats.memcopy_bytes_rmw,
					&dtfs_srv.stats.memcopy_ops_rmw,
					chunk_len);
				if (old_cid && trusted) {
					ret = dts_chunk_read(old_cid, 0,
							     chunk_len, bounce,
							     &have);
					if (ret)
						break;
					if (have > chunk_len)
						have = chunk_len;
					if ((u64)have > trusted)
						have = (u32)trusted;
					dts_memcopy_account(
						&dtfs_srv.stats.memcopy_bytes_rmw,
						&dtfs_srv.stats.memcopy_ops_rmw,
						have);
				}
				memcpy(bounce + in_off, data + done, n);
				dts_memcopy_account(
					&dtfs_srv.stats.memcopy_bytes_rmw,
					&dtfs_srv.stats.memcopy_ops_rmw, n);
				cid = dts_chunk_store_err(bounce, chunk_len,
							  &cerr);
			}
		}
		if (!cid) {
			ret = cerr ? cerr : -EIO;
			break;
		}
		{
			int sret = dts_tree_set_extent(tree, idx, cid);

			if (sret) {
				dts_chunk_put(cid);
				ret = sret;
				break;
			}
		}
		/* The replacement extent is published; the superseded buffer's
		 * bytes are now covered by it (see the full-extent branch). */
		if (superseded)
			dts_wbuf_drop(inode, superseded);
		done += n;
	}
	if (!ret && end > inode->size)
		inode->size = end;
	if (bounce)
		kvfree(bounce);
	return ret;
}

/*
 * Drop every extent with index >= @first below @node, copying shared nodes
 * on the boundary path.  The caller's reference on @node is consumed on
 * success (the returned node carries it); on error the subtree is left in
 * place and the caller keeps its reference.  Only extents past the new EOF
 * are affected, so a deferred release on ENOMEM cannot expose stale bytes.
 */
static struct dts_tnode *dts_prune_suffix(struct dts_tnode *node, u8 level,
					  u64 first)
{
	u32 slot = (u32)((first >> (level * DTS_TREE_SHIFT)) &
			 (DTS_TREE_FANOUT - 1));
	struct dts_tnode *priv = node;
	u32 i;

	if (!node)
		return NULL;
	if (refcount_read(&node->refs) > 1) {
		priv = dts_node_copy(node);
		if (IS_ERR(priv))
			return priv;
	}
	if (level == 0) {
		for (i = slot; i < DTS_TREE_FANOUT; i++) {
			if (priv->u.cid[i]) {
				dts_cid_release(priv->u.cid[i]);
				priv->u.cid[i] = 0;
			}
		}
	} else {
		struct dts_tnode *child = priv->u.child[slot];

		if (child) {
			struct dts_tnode *newchild =
				dts_prune_suffix(child, level - 1, first);

			if (IS_ERR(newchild)) {
				if (priv != node)
					dts_node_release(priv);
				return newchild;
			}
			if (newchild != child)
				priv->u.child[slot] = newchild;
		}
		for (i = slot + 1; i < DTS_TREE_FANOUT; i++) {
			if (priv->u.child[i]) {
				dts_node_release(priv->u.child[i]);
				priv->u.child[i] = NULL;
			}
		}
	}
	if (priv != node)
		dts_node_release(node);
	return priv;
}

int dts_tree_truncate(struct dts_inode *inode, u64 size)
{
	struct dts_tree *tree = inode->tree;
	u64 gran = 1ULL << dts_gran_shift;
	u64 first_drop;
	struct dts_tnode *root;

	if (size > DTS_MAX_FILE_SIZE)
		return -EFBIG;
	/* A10-C1 barrier: the shrink tail-zeroing and the grow watermark settle
	 * below read and rewrite the EOF extent through the tree, so buffered
	 * granules must be COW'd first (a no-op when nothing is buffered). */
	if (inode->u.reg.wbuf_count) {
		int wret = dts_tree_flush_wbufs(inode);

		if (wret)
			return wret;
	}
	if (!tree || size >= inode->size) {
		/* Growing (or no data): new bytes read as holes; a stale chunk
		 * tail is clamped away by the EOF check in dts_tree_write().  If a
		 * failed shrink left extents above the watermark, the growth past
		 * it must first settle them or the old bytes would reappear (H2). */
		if (size > inode->size && inode->trunc_watermark &&
		    size > inode->trunc_watermark) {
			int sret = dts_tree_settle_watermark(inode);

			if (sret)
				return sret;
		}
		inode->size = size;
		return 0;
	}
	/*
	 * Shrinking.  The extent release below is best effort, but the EOF
	 * tail zeroing is load-bearing: reads clamp to inode->size, so a
	 * later grow would expose any pre-shrink bytes left in the tail
	 * chunk.  Do it before the size update and surface a budget -EBUSY
	 * (nothing has changed yet, so the caller's retry repeats it).
	 */
	first_drop = DIV_ROUND_UP_ULL(size, gran);

	/* Zero the tail of the extent that now holds EOF, if it is partial. */
	if (size & (gran - 1)) {
		u64 idx = size >> dts_gran_shift;
		u64 base = idx << dts_gran_shift;
		u32 keep = (u32)(size - base);
		u64 cid = dts_lookup(tree, idx);

		if (cid) {
			u8 *bounce = kvmalloc(keep, GFP_KERNEL);
			u32 have = 0;

			if (!bounce)
				return -ENOMEM;
			if (!dts_chunk_read(cid, 0, keep, bounce, &have)) {
				u64 new_cid;
				int cerr = 0;

				if (have > keep)
					have = keep;
				if (have < keep)
					memset(bounce + have, 0,
					       keep - have);
				new_cid = dts_chunk_store_err(bounce, keep,
							      &cerr);
				kvfree(bounce);
				if (!new_cid)
					return cerr ? cerr : -EIO;
				{
					int sret = dts_tree_set_extent(
						tree, idx, new_cid);

					if (sret) {
						dts_chunk_put(new_cid);
						return sret;
					}
				}
			} else {
				kvfree(bounce);
			}
		}
	}
	inode->size = size;

	if (!size) {
		if (tree->height == 0) {
			unsigned long flags;
			u64 old;

			spin_lock_irqsave(&tree->lock, flags);
			old = tree->single_cid;
			tree->single_cid = 0;
			spin_unlock_irqrestore(&tree->lock, flags);
			if (old)
				dts_cid_release(old);
		} else {
			unsigned long flags;

			spin_lock_irqsave(&tree->lock, flags);
			root = tree->root;
			tree->root = NULL;
			tree->height = 0;
			spin_unlock_irqrestore(&tree->lock, flags);
			if (root)
				dts_node_release(root);
		}
		inode->trunc_watermark = 0;
		return 0;
	}
	{
		u64 mark = first_drop << dts_gran_shift;
		int perr;

		/* An older watermark (from an earlier failed shrink at a smaller
		 * size) starts lower; release from there so no stale extent
		 * survives between the two boundaries. */
		if (inode->trunc_watermark && inode->trunc_watermark < mark)
			mark = inode->trunc_watermark;
		perr = dts_tree_drop_from(tree, mark);
		if (perr) {
			/* Keep the size change (reads clamp to it) but remember the
			 * boundary: every later grow past it retries this release and
			 * fails EBUSY until it succeeds (H2). */
			inode->trunc_watermark = mark;
			pr_warn_ratelimited("dtfs_srv: truncate release deferred (%d) watermark=%llu\n",
					    perr, mark);
		} else {
			inode->trunc_watermark = 0;
		}
	}
	return 0;
}

void dts_tree_put(struct dts_inode *inode)
{
	struct dts_tree *tree = inode->tree;
	struct dts_tnode *root = NULL;
	unsigned long flags;
	u64 scid = 0;
	u8 h;

	if (!tree)
		return;
	/* A10-C1: the inode is going away; unflushed buffer content dies with it
	 * exactly like an unflushed page cache would.  Buffers require a tree,
	 * so this is the single teardown site (free_data / module exit). */
	dts_wbuf_discard_all(inode);
	spin_lock_irqsave(&tree->lock, flags);
	h = tree->height;
	if (h == 0)
		scid = tree->single_cid;
	else
		root = tree->root;
	spin_unlock_irqrestore(&tree->lock, flags);
	inode->tree = NULL;
	kfree(tree);
	dts_tree_uncharge(sizeof(*tree));
	if (scid)
		dts_cid_release(scid);
	dts_node_release(root);
}

int dts_tree_clone(const struct dts_inode *src, struct dts_inode *dst)
{
	struct dts_tree *st = src->tree;
	struct dts_tree *dt = dst->tree;
	struct dts_tnode *root = NULL;
	unsigned long flags;
	u64 scid = 0;
	u8 sh = 0;
	int ret;

	if (src == dst)
		return -EINVAL;
	if (dt) {
		bool busy;

		spin_lock_irqsave(&dt->lock, flags);
		busy = (dt->height == 0) ? (dt->single_cid != 0) :
					   (dt->root != NULL);
		spin_unlock_irqrestore(&dt->lock, flags);
		if (busy)
			return -EBUSY;
	}
	if (st) {
		spin_lock_irqsave(&st->lock, flags);
		sh = st->height;
		if (sh == 0) {
			scid = st->single_cid;
		} else {
			root = st->root;
			if (root)
				refcount_inc(&root->refs);
		}
		spin_unlock_irqrestore(&st->lock, flags);
		if (scid) {
			if (dts_chunk_retain(scid))
				return -EIO;
			atomic64_inc(&dts_cids_live);
		}
	}
	if (!dt) {
		ret = dts_tree_charge(sizeof(*dt));
		if (ret) {
			if (scid)
				dts_cid_release(scid);
			dts_node_release(root);
			return ret;
		}
		dt = kzalloc(sizeof(*dt), GFP_KERNEL);
		if (!dt) {
			dts_tree_uncharge(sizeof(*dt));
			if (scid)
				dts_cid_release(scid);
			dts_node_release(root);
			return -ENOMEM;
		}
		spin_lock_init(&dt->lock);
		dst->tree = dt;
		/* A10-C1: this path builds the tree object directly, so the
		 * write-buffer list head the write path uses must be initialized
		 * here exactly like dts_tree_create does (the clone contract
		 * requires an empty destination root; it starts with no buffers). */
		INIT_LIST_HEAD(&dst->u.reg.wbufs);
		dst->u.reg.wbuf_count = 0;
		dst->u.reg.wbuf_bytes = 0;
	}
	spin_lock_irqsave(&dt->lock, flags);
	dt->height = sh;
	if (sh == 0)
		dt->single_cid = scid;
	else
		dt->root = root;
	spin_unlock_irqrestore(&dt->lock, flags);
	dst->size = src->size;
	dst->trunc_watermark = src->trunc_watermark;
	return 0;
}

u64 dts_tree_stat_nodes(void)
{
	return (u64)atomic64_read(&dts_nodes_live);
}

u64 dts_tree_stat_bytes(void)
{
	return (u64)atomic64_read(&dts_nodes_bytes);
}

u64 dts_tree_stat_budget_used(void)
{
	return (u64)atomic64_read(&dts_tree_budget_used);
}

u32 dts_tree_stat_warned(void)
{
	return READ_ONCE(dts_tree_watermark_warned) ? 1U : 0U;
}

u64 dts_tree_stat_budget_cap(void)
{
	return (u64)dts_tree_bytes_cap;
}

u64 dts_tree_stat_gate_rejects(void)
{
	return (u64)atomic64_read(&dts_tree_gate_rejects);
}

/* ---- M5 K1 export: extent walk (caller holds inode->lock) ---- */

u32 dts_tree_gran(void)
{
	return dts_param_gran;
}

u8 dts_tree_height(void)
{
	return dts_height;
}

static int dts_next_in_node(struct dts_tnode *node, u8 level, u64 base,
			    u64 from, u64 *idx_out, u64 *cid_out)
{
	u64 span = 1ULL << (level * DTS_TREE_SHIFT);
	u32 slot = from > base ? (u32)((from - base) >> (level * DTS_TREE_SHIFT)) : 0;

	for (; slot < DTS_TREE_FANOUT; slot++) {
		if (level == 0) {
			if (!node->u.cid[slot])
				continue;	/* hole */
			*idx_out = base + slot;
			*cid_out = node->u.cid[slot];
			return 0;
		}
		if (!node->u.child[slot])
			continue;
		if (!dts_next_in_node(node->u.child[slot], level - 1,
				      base + (u64)slot * span, from, idx_out,
				      cid_out))
			return 0;
	}
	return -ENOENT;
}

/*
 * B07 (2026-11-21, review fix): allocated bytes of the extent tree, per
 * extent index.  A live write buffer REPLACES the index's image when it
 * flushes (a partial-granule write over an already-mapped extent creates
 * the buffer from the old chunk but the tree still maps that chunk until
 * the flush publishes), so an index's allocation is max(tree chunk bytes,
 * pending buffer bytes) -- never their sum.  A buffer over a hole index
 * contributes its own bytes.  Caller holds inode->lock.
 *
 * Returns 0 and fills *bytes on success; a hard walk error (-EIO from a
 * zero-size chunk, chunk store not ready) is returned so the caller falls
 * back to a conservative caliber instead of trusting a partial sum.
 */
int dts_tree_alloc_bytes(struct dts_inode *inode, u64 *bytes)
{
	struct dts_tree *tree;
	struct dts_wbuf *w;
	u64 index = 0, cid, len, total = 0;
	int ret;

	if (!inode || !bytes)
		return -EINVAL;
	tree = inode->tree;
	while (!(ret = dts_tree_extent_next(inode, &index, &cid, &len)))
		total += len;
	if (ret != -ENOENT)
		return ret;
	if (inode->u.reg.wbuf_count) {
		list_for_each_entry(w, &inode->u.reg.wbufs, node) {
			u64 have = 0;

			if (tree) {
				u64 wcid = dts_lookup(tree, w->idx);

				if (wcid)
					have = dts_chunk_size(wcid);
			}
			if ((u64)w->chunk_len > have)
				total += (u64)w->chunk_len - have;
		}
	}
	*bytes = total;
	return 0;
}

int dts_tree_extent_next(struct dts_inode *inode, u64 *index, u64 *cid,
			 u64 *len)
{
	struct dts_tree *tree;
	struct dts_tnode *root;
	u64 idx, found = 0, found_cid = 0;
	u32 gran;
	int ret;

	if (!inode || !index || !cid || !len)
		return -EINVAL;
	tree = inode->tree;
	if (!tree)
		return -ENOENT;
	idx = *index;
	gran = dts_param_gran;
	if (tree->height == 0) {
		unsigned long flags;

		spin_lock_irqsave(&tree->lock, flags);
		found_cid = tree->single_cid;
		spin_unlock_irqrestore(&tree->lock, flags);
		if (idx > 0 || !found_cid)
			return -ENOENT;
		found = 0;
	} else {
		root = dts_root_snapshot(tree);
		if (!root)
			return -ENOENT;
		if (tree->height < DTS_TREE_MAX_HEIGHT &&
		    (idx >> (tree->height * DTS_TREE_SHIFT)) != 0)
			return -ENOENT;
		ret = dts_next_in_node(root, tree->height - 1, 0, idx, &found,
				       &found_cid);
		if (ret)
			return ret;
	}
	if (found * gran >= inode->size)
		return -ENOENT;
	*index = found + 1;
	*cid = found_cid;
	/* The mapped bytes are the stored chunk's bytes: a sub-granule tail
	 * write stores a short chunk, and the logical bytes past it are a
	 * hole even though they fall inside this extent index. */
	*len = dts_chunk_size(found_cid);
	if (!*len)
		return -EIO;
	return 0;
}

/* ---- A13 H2 state walk/import (design srv-hot-upgrade.md §4.4) ---- */

static int dts_state_walk_node(struct dts_tnode *node, dts_tree_state_emit emit,
			       void *ctx)
{
	__u64 slots[DTS_TREE_FANOUT];
	u32 i;
	int ret;

	if (!node)
		return 0;
	for (i = 0; i < DTS_TREE_FANOUT; i++) {
		if (node->level) {
			ret = dts_state_walk_node(node->u.child[i], emit, ctx);
			if (ret)
				return ret;
		}
	}
	if (node->level) {
		for (i = 0; i < DTS_TREE_FANOUT; i++)
			slots[i] = node->u.child[i] ?
				   (__u64)(unsigned long)node->u.child[i] : 0;
	} else {
		for (i = 0; i < DTS_TREE_FANOUT; i++)
			slots[i] = node->u.cid[i];
	}
	return emit(ctx, (__u64)(unsigned long)node, node->level,
		    (u32)refcount_read(&node->refs), node->level == 0, slots);
}

int dts_tree_state_walk(struct dts_inode *inode, dts_tree_state_emit emit,
			void *ctx, __u64 *root_id)
{
	struct dts_tree *tree;
	struct dts_tnode *root;
	int ret;

	if (!inode || !emit)
		return -EINVAL;
	if (root_id)
		*root_id = 0;
	tree = inode->tree;
	if (!tree)
		return 0;
	if (tree->height == 0) {
		if (!tree->single_cid)
			return 0;
		ret = dts_tree_promote_zero(tree);
		if (ret)
			return ret;
	}
	root = dts_root_snapshot(tree);
	if (!root)
		return 0;
	if (root_id)
		*root_id = (__u64)(unsigned long)root;
	return dts_state_walk_node(root, emit, ctx);
}

struct dts_tree_import_ctx {
	const struct dts_tree_node_spec *spec;
	u32 count;
	struct dts_tnode **tnodes;	/* by spec index */
	u8 *color;			/* 0 unvisited, 1 in progress, 2 done */
	struct xarray id_map;		/* id -> index + 1 */
	struct dts_tree **attached;	/* by root index, NULL until attached */
};

static int dts_import_lookup(struct dts_tree_import_ctx *ctx, u64 id,
			     u32 *index)
{
	void *e = xa_load(&ctx->id_map, id);

	if (!e)
		return -ENOENT;
	*index = (u32)xa_to_value(e) - 1;
	return 0;
}

static int dts_import_visit(struct dts_tree_import_ctx *ctx, u32 index)
{
	const struct dts_tree_node_spec *n = &ctx->spec[index];
	u32 i, child;

	if (ctx->color[index] == 1)
		return -ELOOP;		/* cycle */
	if (ctx->color[index] == 2)
		return 0;
	ctx->color[index] = 1;
	if (!n->leaf) {
		for (i = 0; i < DTS_TREE_FANOUT; i++) {
			if (!n->slot[i])
				continue;
			if (dts_import_lookup(ctx, n->slot[i], &child))
				return -ENOENT;
			if (ctx->spec[child].level + 1 != n->level)
				return -EINVAL;
			{
				int ret = dts_import_visit(ctx, child);

				if (ret)
					return ret;
			}
		}
	}
	ctx->color[index] = 2;
	return 0;
}

static void dts_import_release_built(struct dts_tree_import_ctx *ctx)
{
	u32 i, j;

	/* attached[] trees are detached by the caller before this runs. */
	for (i = 0; i < ctx->count; i++) {
		struct dts_tnode *node = ctx->tnodes[i];

		if (!node)
			continue;
		if (!node->level) {
			for (j = 0; j < DTS_TREE_FANOUT; j++)
				if (node->u.cid[j])
					dts_cid_release(node->u.cid[j]);
		}
		dts_node_free(node);
		ctx->tnodes[i] = NULL;
	}
}

int dts_tree_state_import(const struct dts_tree_node_spec *nodes,
			  u32 node_count,
			  const struct dts_tree_import_root *roots,
			  u32 root_count)
{
	struct dts_tree_import_ctx ctx = { };
	u32 *order = NULL;
	u32 max_level = 0;
	u32 i, r;
	int ret = 0;

	if (!nodes || !node_count || !roots || !root_count)
		return -EINVAL;
	if (!dts_height || dts_height > DTS_TREE_MAX_HEIGHT)
		return -EINVAL;
	ctx.spec = nodes;
	ctx.count = node_count;
	ctx.tnodes = kvcalloc(node_count, sizeof(*ctx.tnodes), GFP_KERNEL);
	ctx.color = kvcalloc(node_count, sizeof(*ctx.color), GFP_KERNEL);
	ctx.attached = kvcalloc(root_count, sizeof(*ctx.attached), GFP_KERNEL);
	order = kvcalloc(node_count, sizeof(*order), GFP_KERNEL);
	if (!ctx.tnodes || !ctx.color || !ctx.attached || !order) {
		ret = -ENOMEM;
		goto out_free;
	}
	xa_init(&ctx.id_map);
	/* ids, levels and the temporary map. */
	for (i = 0; i < node_count; i++) {
		const struct dts_tree_node_spec *n = &nodes[i];

		if (!n->id || n->level >= dts_height) {
			ret = -EINVAL;
			goto out_map;
		}
		if (xa_load(&ctx.id_map, n->id)) {
			ret = -EEXIST;
			goto out_map;
		}
		if (xa_err(xa_store(&ctx.id_map, n->id,
				    xa_mk_value(i + 1), GFP_KERNEL))) {
			ret = -ENOMEM;
			goto out_map;
		}
		if (n->level > max_level)
			max_level = n->level;
	}
	/* graph shape: children exist one level down and there are no cycles */
	for (i = 0; i < node_count; i++) {
		ret = dts_import_visit(&ctx, i);
		if (ret)
			goto out_map;
	}
	/* refcount equation: parent edges + root attachments == spec.refs */
	{
		u32 *refs = kvcalloc(node_count, sizeof(*refs), GFP_KERNEL);

		if (!refs) { ret = -ENOMEM; goto out_map; }
		for (i = 0; i < node_count; i++) {
			u32 j;

			if (nodes[i].leaf)
				continue;
			for (j = 0; j < DTS_TREE_FANOUT; j++) {
				u32 child;

				if (!nodes[i].slot[j])
					continue;
				if (dts_import_lookup(&ctx, nodes[i].slot[j],
						      &child)) {
					kfree(refs);
					ret = -ENOENT;
					goto out_map;
				}
				refs[child]++;
			}
		}
		for (r = 0; r < root_count; r++) {
			u32 idx;

			if (dts_import_lookup(&ctx, roots[r].node_id, &idx)) {
				kfree(refs);
				ret = -ENOENT;
				goto out_map;
			}
			if (nodes[idx].level >= dts_height) {
				kfree(refs);
				ret = -EINVAL;
				goto out_map;
			}
			refs[idx]++;
		}
		for (i = 0; i < node_count; i++) {
			if (refs[i] != nodes[i].refs) {
				kfree(refs);
				ret = -EPROTO;
				goto out_map;
			}
		}
		kfree(refs);
	}
	/* Build bottom-up: order the specs by level (a level cursor array is
	 * a stable counting sort), leaves first so inner slots resolve. */
	{
		u32 lvl;
		u32 *cursor = kvcalloc(max_level + 1, sizeof(*cursor), GFP_KERNEL);

		if (!cursor) { ret = -ENOMEM; goto out_map; }
		for (i = 0; i < node_count; i++)
			cursor[nodes[i].level]++;
		{
			u32 sum = 0;

			for (lvl = 0; lvl <= max_level; lvl++) {
				u32 n = cursor[lvl];

				cursor[lvl] = sum;
				sum += n;
			}
		}
		for (i = 0; i < node_count; i++)
			order[cursor[nodes[i].level]++] = i;
		kfree(cursor);
	}
	for (i = 0; i < node_count; i++) {
		u32 idx = order[i];
		const struct dts_tree_node_spec *n = &nodes[idx];
		struct dts_tnode *node;
		int err = 0;
		u32 j;

		node = dts_node_alloc_err(n->level, &err);
		if (!node) {
			ret = err ? err : -ENOMEM;
			goto out_release;
		}
		ctx.tnodes[idx] = node;
		if (n->leaf) {
			for (j = 0; j < DTS_TREE_FANOUT; j++) {
				u64 cid = n->slot[j];

				if (!cid)
					continue;
				if (dts_chunk_retain(cid)) {
					ret = -ENOENT;
					goto out_release;
				}
				node->u.cid[j] = cid;
				atomic64_inc(&dts_cids_live);
			}
		} else {
			for (j = 0; j < DTS_TREE_FANOUT; j++) {
				u32 child;

				if (!n->slot[j])
					continue;
				if (dts_import_lookup(&ctx, n->slot[j],
						      &child)) {
					ret = -ENOENT;
					goto out_release;
				}
				node->u.child[j] = ctx.tnodes[child];
			}
		}
		refcount_set(&node->refs, n->refs);
	}
	for (r = 0; r < root_count; r++) {
		struct dts_inode *inode;
		struct dts_tree *tree;
		u32 idx;

		if (dts_import_lookup(&ctx, roots[r].node_id, &idx)) {
			ret = -ENOENT;
			goto out_detach;
		}
		inode = dts_inode_get_locked(roots[r].ino);
		if (!inode || inode->tree) {
			if (inode)
				dts_inode_put(inode);
			ret = inode ? -EEXIST : -ENOENT;
			goto out_detach;
		}
		tree = kzalloc(sizeof(*tree), GFP_KERNEL);
		if (!tree) {
			dts_inode_put(inode);
			ret = -ENOMEM;
			goto out_detach;
		}
		if (dts_tree_charge(sizeof(*tree))) {
			kfree(tree);
			dts_inode_put(inode);
			ret = -EBUSY;
			goto out_detach;
		}
		spin_lock_init(&tree->lock);
		tree->height = nodes[idx].level + 1U;
		tree->root = ctx.tnodes[idx];
		inode->tree = tree;
		/* A10-C1: imported REG inodes start with an empty write-buffer
		 * list (the stream carries COW'd extents only). */
		INIT_LIST_HEAD(&inode->u.reg.wbufs);
		inode->u.reg.wbuf_count = 0;
		inode->u.reg.wbuf_bytes = 0;
		ctx.attached[r] = tree;
		dts_inode_put(inode);	/* importer: drop only, never reap */
	}
	xa_destroy(&ctx.id_map);
	kvfree(ctx.tnodes);
	kvfree(ctx.color);
	kvfree(ctx.attached);
	kvfree(order);
	return 0;

out_detach:
	for (r = 0; r < root_count; r++) {
		struct dts_inode *inode;

		if (!ctx.attached[r])
			continue;
		inode = dts_inode_get_locked(roots[r].ino);
		if (inode) {
			if (inode->tree == ctx.attached[r])
				inode->tree = NULL;
			dts_inode_put(inode);
		}
		dts_tree_uncharge(sizeof(struct dts_tree));
		kfree(ctx.attached[r]);
		ctx.attached[r] = NULL;
	}
out_release:
	dts_import_release_built(&ctx);
out_map:
	xa_destroy(&ctx.id_map);
out_free:
	kvfree(ctx.tnodes);
	kvfree(ctx.color);
	kvfree(ctx.attached);
	kvfree(order);
	return ret;
}

/* ---- selftest ---- */

static void dts_selftest_pattern(u8 *buf, u32 len, u32 seed)
{
	u32 i;

	for (i = 0; i < len; i++)
		buf[i] = (u8)(i * 131 + (i >> 9) * 17 + seed);
}

static int dts_selftest_read(struct dts_inode *inode, u64 off, u32 len,
			     const u8 *expect, u32 expect_len, const char *what)
{
	u8 *buf;
	u32 got = 0;
	int ret;

	buf = kvmalloc(len ? len : 1, GFP_KERNEL);
	if (!buf)
		return -ENOMEM;
	ret = dts_tree_read(inode, off, len, buf, &got);
	if (ret) {
		pr_err("tree selftest [%s]: read(%llu,%u) failed: %d\n",
		       what, (unsigned long long)off, len, ret);
	} else if (got != expect_len) {
		pr_err("tree selftest [%s]: read(%llu,%u) returned %u, want %u\n",
		       what, (unsigned long long)off, len, got, expect_len);
		ret = -EIO;
	} else if (expect_len && memcmp(buf, expect, expect_len)) {
		u32 i = 0;

		while (i < expect_len && buf[i] == expect[i])
			i++;
		pr_err("tree selftest [%s]: mismatch at %u (got %02x want %02x)\n",
		       what, i, buf[i], expect[i]);
		ret = -EIO;
	}
	kvfree(buf);
	return ret;
}

static int dts_selftest_verify(struct dts_inode *inode, const u8 *expect,
			       u32 len, const char *what)
{
	if (inode->size != len) {
		pr_err("tree selftest [%s]: size %llu, want %u\n",
		       what, (unsigned long long)inode->size, len);
		return -EIO;
	}
	return dts_selftest_read(inode, 0, len, expect, len, what);
}

int dts_tree_selftest(void)
{
	struct dts_inode a, b;
	u8 *expect_a = NULL, *expect_b = NULL;
	u64 nodes_base, cids_base, nodes_clone;
	u64 gran, probe;
	u32 off1 = 1000, len1, total;
	u32 off2, len2, off3, len3, off4, len4, off5, len5;
	u32 trim, grow, off6, len6 = 2000;
	int ret = 0;

	if (!dts_tree_ready) {
		ret = dts_tree_init();
		if (ret)
			return ret;
	}
	probe = dts_chunk_store((const u8 *)"dtfs-tree-probe", 16);
	if (!probe) {
		pr_info("tree selftest skipped: chunk store unavailable (not implemented or over budget)\n");
		return 0;
	}
	dts_chunk_put(probe);

	gran = 1ULL << dts_gran_shift;
	len1 = (u32)(2 * gran + 3 * 1024);
	total = off1 + len1;
	off2 = (u32)(gran / 2);
	len2 = (u32)min_t(u64, 5000, gran / 8);
	off3 = (u32)(gran - 1000);
	len3 = (u32)min_t(u64, 3000, gran / 4);
	off4 = (u32)(gran + gran / 4);
	len4 = (u32)(gran / 8);
	off5 = (u32)(gran + gran / 2);
	len5 = (u32)(gran / 8);
	trim = (u32)(gran / 2 + 123);
	grow = (u32)(2 * gran + 777);
	off6 = trim + 100;

	memset(&a, 0, sizeof(a));
	memset(&b, 0, sizeof(b));
	mutex_init(&a.lock);
	mutex_init(&b.lock);
	INIT_LIST_HEAD(&a.xattrs);
	INIT_LIST_HEAD(&b.xattrs);
	refcount_set(&a.refs, 1);
	refcount_set(&b.refs, 1);
	a.kind = DTS_KIND_REG;
	b.kind = DTS_KIND_REG;

	nodes_base = dts_tree_stat_nodes();
	cids_base = (u64)atomic64_read(&dts_cids_live);

	expect_a = kvmalloc(total, GFP_KERNEL);
	expect_b = kvmalloc(total, GFP_KERNEL);
	if (!expect_a || !expect_b) {
		ret = -ENOMEM;
		goto out;
	}
	memset(expect_a, 0, total);
	memset(expect_b, 0, total);

	/* Unaligned write spanning three extents. */
	ret = dts_tree_create(&a);
	if (ret)
		goto out;
	dts_selftest_pattern(expect_a + off1, len1, 0x11);
	ret = dts_tree_write(&a, off1, expect_a + off1, len1);
	if (ret) {
		pr_err("tree selftest: initial write failed: %d\n", ret);
		goto out;
	}
	ret = dts_selftest_verify(&a, expect_a, total, "initial write");
	if (ret)
		goto out;

	/* Small unaligned overwrite inside one extent (read-modify-write). */
	dts_selftest_pattern(expect_a + off2, len2, 0x22);
	ret = dts_tree_write(&a, off2, expect_a + off2, len2);
	if (ret) {
		pr_err("tree selftest: rmw overwrite failed: %d\n", ret);
		goto out;
	}
	ret = dts_selftest_verify(&a, expect_a, total, "rmw overwrite");
	if (ret)
		goto out;

	/* Overwrite crossing an extent boundary (split into two pieces). */
	dts_selftest_pattern(expect_a + off3, len3, 0x33);
	ret = dts_tree_write(&a, off3, expect_a + off3, len3);
	if (ret) {
		pr_err("tree selftest: split overwrite failed: %d\n", ret);
		goto out;
	}
	ret = dts_selftest_verify(&a, expect_a, total, "split overwrite");
	if (ret)
		goto out;

	/* Clone must share the root and allocate nothing. */
	memcpy(expect_b, expect_a, total);
	nodes_clone = dts_tree_stat_nodes();
	ret = dts_tree_clone(&a, &b);
	if (ret) {
		pr_err("tree selftest: clone failed: %d\n", ret);
		goto out;
	}
	if (!b.tree || b.tree->root != a.tree->root) {
		pr_err("tree selftest: clone did not share the root\n");
		ret = -EIO;
		goto out;
	}
	if (refcount_read(&b.tree->root->refs) != 2) {
		pr_err("tree selftest: root refcount %d, want 2\n",
		       refcount_read(&b.tree->root->refs));
		ret = -EIO;
		goto out;
	}
	if (dts_tree_stat_nodes() != nodes_clone) {
		pr_err("tree selftest: clone allocated tree nodes\n");
		ret = -EIO;
		goto out;
	}
	ret = dts_selftest_verify(&b, expect_b, total, "clone content");
	if (ret)
		goto out;

	/* Write on a: copy-on-write, b must not change.  A10-C1: a partial-
	 * extent write may collect in the per-extent write buffer, so the COW
	 * barrier (flush) is what publishes the tree update; the buffered path
	 * is itself exercised by the verify reads below. */
	dts_selftest_pattern(expect_a + off4, len4, 0x44);
	ret = dts_tree_write(&a, off4, expect_a + off4, len4);
	if (ret) {
		pr_err("tree selftest: write after clone failed: %d\n", ret);
		goto out;
	}
	ret = dts_tree_flush_wbufs(&a);
	if (ret) {
		pr_err("tree selftest: flush after clone write failed: %d\n",
		       ret);
		goto out;
	}
	if (a.tree->root == b.tree->root) {
		pr_err("tree selftest: write did not copy the shared root\n");
		ret = -EIO;
		goto out;
	}
	ret = dts_selftest_verify(&a, expect_a, total, "cow write a");
	if (ret)
		goto out;
	ret = dts_selftest_verify(&b, expect_b, total, "clone isolation a");
	if (ret)
		goto out;

	/* Write on b: a must not change either. */
	dts_selftest_pattern(expect_b + off5, len5, 0x55);
	ret = dts_tree_write(&b, off5, expect_b + off5, len5);
	if (ret) {
		pr_err("tree selftest: write on clone failed: %d\n", ret);
		goto out;
	}
	ret = dts_selftest_verify(&a, expect_a, total, "clone isolation b");
	if (ret)
		goto out;
	ret = dts_selftest_verify(&b, expect_b, total, "cow write b");
	if (ret)
		goto out;

	/* Truncate into the middle of an extent: EOF and tail semantics. */
	ret = dts_tree_truncate(&a, trim);
	if (ret) {
		pr_err("tree selftest: truncate failed: %d\n", ret);
		goto out;
	}
	ret = dts_selftest_verify(&a, expect_a, trim, "truncate keep prefix");
	if (ret)
		goto out;
	ret = dts_selftest_read(&a, trim, 100, NULL, 0, "read past new EOF");
	if (ret)
		goto out;

	/* Grow again: the truncated tail must read as zeros. */
	ret = dts_tree_truncate(&a, grow);
	if (ret) {
		pr_err("tree selftest: grow failed: %d\n", ret);
		goto out;
	}
	memset(expect_a + trim, 0, grow - trim);
	ret = dts_selftest_verify(&a, expect_a, grow, "zero tail after grow");
	if (ret)
		goto out;

	/* Write into the regrown area. */
	dts_selftest_pattern(expect_a + off6, len6, 0x66);
	ret = dts_tree_write(&a, off6, expect_a + off6, len6);
	if (ret) {
		pr_err("tree selftest: write after grow failed: %d\n", ret);
		goto out;
	}
	ret = dts_selftest_verify(&a, expect_a, grow, "write after grow");
	if (ret)
		goto out;

	/* Truncate to zero drops the root; growing back reads zeros. */
	ret = dts_tree_truncate(&b, 0);
	if (ret)
		goto out;
	if (!b.tree || b.tree->root) {
		pr_err("tree selftest: truncate 0 kept the root\n");
		ret = -EIO;
		goto out;
	}
	ret = dts_selftest_read(&b, 0, 4096, NULL, 0, "empty after truncate 0");
	if (ret)
		goto out;
	ret = dts_tree_truncate(&b, gran);
	if (ret)
		goto out;
	memset(expect_b, 0, gran);
	ret = dts_selftest_verify(&b, expect_b, gran, "zeros after regrow");
	if (ret)
		goto out;

out:
	dts_tree_put(&a);
	dts_tree_put(&b);
	if (!ret) {
		if (a.tree || b.tree) {
			pr_err("tree selftest: tree pointer not cleared\n");
			ret = -EIO;
		} else if (dts_tree_stat_nodes() != nodes_base) {
			pr_err("tree selftest: node leak (%llu left)\n",
			       (unsigned long long)dts_tree_stat_nodes());
			ret = -EIO;
		} else if ((u64)atomic64_read(&dts_cids_live) != cids_base) {
			pr_err("tree selftest: chunk reference leak (%lld left)\n",
			       (long long)((u64)atomic64_read(&dts_cids_live) -
					   cids_base));
			ret = -EIO;
		}
	}
	if (!ret)
		pr_info("tree selftest passed (gran=%uKiB, height=%u)\n",
			(1U << dts_gran_shift) >> 10, dts_height);
	else
		pr_err("tree selftest failed: %d\n", ret);
	kvfree(expect_a);
	kvfree(expect_b);
	return ret;
}
