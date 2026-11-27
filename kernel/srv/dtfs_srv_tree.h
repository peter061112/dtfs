/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * DTFS kernel-side COW extent tree, snapshots and O(1) clone (M3).
 *
 * 契约由总装固定（2C/2E 双方按此实现，不得改签名）。实现见 dtfs_srv_tree.c。
 * 调用方（dtfs_srv_file.c）持有 inode->lock；树内部不再取同一把锁，只在根
 * 指针/引用计数的短临界区使用自己的自旋锁。
 *
 * 语义要点：
 * - extent 粒度由模块参数 tree_gran 配置（4KiB..1MiB 的 2 的幂，默认 256KiB），
 *   每个 extent 映射一个内容寻址 chunk id。
 * - dts_tree_write/truncate 维护 inode->size（逻辑 EOF）；read 以它截断。
 * - dts_tree_clone 只共享数据树（根引用 +1）并把 src->size 复制给 dst；其余
 *   元数据由调用方复制。
 * - dts_tree_put 在 inode 释放时调用；根引用归零的节点递归 put 全部 chunk。
 */
#ifndef DTFS_SRV_TREE_H
#define DTFS_SRV_TREE_H

#include <linux/types.h>

/* 16-ary COW tree (dtfs_srv_tree.c); frozen for the A13 state records. */
#define DTS_TREE_FANOUT 16U
#define DTS_TREE_MAX_HEIGHT 8U

struct dts_inode;

int dts_tree_init(void);
void dts_tree_exit(void);

/* 为 inode 建立空树（inode->tree 由本函数分配并挂载）。 */
int dts_tree_create(struct dts_inode *inode);

/* Rank 11: try to serve a read by pinning chunk payloads instead of copying
 * (returns 1 with npins and out_len set, or 0 when a hole/pin failure makes
 * the copy path necessary; the caller then calls dts_tree_read()).  Requires
 * inode->lock, like dts_tree_read(). */
int dts_tree_read_pinned(struct dts_inode *inode, u64 off, u32 len,
			 struct dts_chunk_pin *pins, u32 cap, u32 *npins,
			 u32 *out_len);
int dts_tree_read(struct dts_inode *inode, u64 off, u32 len, u8 *out,
		  u32 *out_len);
int dts_tree_write(struct dts_inode *inode, u64 off, const u8 *data, u32 len);
int dts_tree_truncate(struct dts_inode *inode, u64 size);

/* 释放 inode 的树引用（nlink==0 且无句柄时由 file/free_data 调用）。 */
void dts_tree_put(struct dts_inode *inode);

/* O(1) 克隆：dst 与 src 共享树根（根引用计数 +1，写入时 COW）。 */
int dts_tree_clone(const struct dts_inode *src, struct dts_inode *dst);

/* A10-C1 per-extent write buffer.  Consumer-side barriers (snapshot/clone
 * capture, state export, truncate) call this with inode->lock held to COW
 * every buffered extent into the tree so the tree carries the full current
 * content; reads flush the overlapping buffers the same way.  Returns 0 when
 * nothing is buffered or every flush succeeded. */
int dts_tree_flush_wbufs(struct dts_inode *inode);
/* Live write-buffer memory (gauge) and buffer count, for /proc stats. */
u64 dts_tree_wbuf_bytes_used(void);
u64 dts_tree_wbuf_buffers_live(void);
u64 dts_tree_wbuf_cap(void);
u64 dts_tree_wbuf_inode_cap(void);

u64 dts_tree_stat_nodes(void);
u64 dts_tree_stat_bytes(void);

/* 树结构（dts_tree + dts_tnode）内存硬预算；0 = 不限制。
 * used 超出 cap 后新的树分配以 -EBUSY/-ENOMEM 失败，写入路径背压。 */
u64 dts_tree_stat_budget_used(void);
u32 dts_tree_stat_warned(void);
u64 dts_tree_stat_budget_cap(void);
/* D1: number of extent-tree allocation rejections caused by the tree_bytes
 * budget (retryable -EBUSY), as opposed to true allocation failures. */
u64 dts_tree_stat_gate_rejects(void);

/* M5 K1 export (KEP v1): the extent granularity and a resumable walk over a
 * file's mapped extents.  Callers hold inode->lock (or otherwise serialize
 * against writes).  *index starts at 0; each call returns the first mapped
 * extent with index >= *index and advances *index past it:
 *   0 found (cid and len filled, holes skipped), -ENOENT end of file. */
u32 dts_tree_gran(void);
u8 dts_tree_height(void);
int dts_tree_alloc_bytes(struct dts_inode *inode, u64 *bytes);
int dts_tree_extent_next(struct dts_inode *inode, u64 *index, u64 *cid,
			 u64 *len);

/* M5 K1 export (KEP v1) and A13 H2 state walk share the resumable extent
 * accessor above.  A13 H2 record-stream export/import of the COW graph
 * (design srv-hot-upgrade.md §4.4/Appendix A):
 * - dts_tree_state_walk() emits every node of @inode's tree post-order
 *   (children before parents) with the kernel's true refcount and raw slot
 *   values: leaf slots are runtime cids, inner slots are node ids (the node
 *   pointer value).  Caller holds inode->lock.
 * - dts_tree_state_import() validates the whole graph (unique ids, levels,
 *   child existence, acyclicity, refcount equation) and builds the nodes,
 *   taking one chunk reference per leaf slot, then attaches every root to
 *   its inode.  On any failure everything it built is released and the
 *   slot stays empty.  Caller holds ns_lock for writing. */
struct dts_tree_node_spec {
	__u64 id;
	__u32 refs;	/* final COW refcount (parent edges + root attaches) */
	__u8 level;
	__u8 leaf;
	__u64 slot[DTS_TREE_FANOUT];
};

struct dts_tree_import_root {
	__u64 ino;
	__u64 node_id;
};

typedef int (*dts_tree_state_emit)(void *ctx, __u64 node_id, u8 level,
				   u32 refs, bool leaf, const __u64 *slots);

int dts_tree_state_walk(struct dts_inode *inode, dts_tree_state_emit emit,
			void *ctx, __u64 *root_id);
int dts_tree_state_import(const struct dts_tree_node_spec *nodes,
			  u32 node_count,
			  const struct dts_tree_import_root *roots,
			  u32 root_count);

/* 建树/写/读/clone 隔离/truncate/释放 全流程自检；模块参数 tree_selftest=1
 * 时在 dts_tree_init() 内运行并以失败姿态拒绝加载。chunk store 不可用时跳过。 */
int dts_tree_selftest(void);

#endif /* DTFS_SRV_TREE_H */
