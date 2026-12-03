// SPDX-License-Identifier: GPL-2.0-only
/*
 * DTFS kernel-side file data path.
 *
 * M3: regular-file bytes live in the COW extent tree (dtfs_srv_tree.c) over
 * the content-addressed chunk store (dtfs_srv_chunk.c); reads/writes are
 * copy-on-write and snapshots/clones share tree roots.  The page xarray is
 * kept only for the (empty) FIFO/SOCK data store.
 *
 * Callers hold inode->lock for read/write/truncate.  Reaping and module exit
 * call dts_inode_free_data() without the inode lock (no concurrent users).
 */
#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/slab.h>
#include <linux/timekeeping.h>

#include "dtfs_srv.h"
#include "dtfs_srv_tree.h"

int dts_file_read(struct dts_inode *inode, u64 offset, u32 size, u8 *out,
		  u32 *out_len)
{
	*out_len = 0;
	if (inode->kind != DTS_KIND_REG)
		return -EINVAL;
	if (!inode->tree)
		return -EIO;
	return dts_tree_read(inode, offset, size, out, out_len);
}

int dts_file_read_pinned(struct dts_inode *inode, u64 offset, u32 size,
			 struct dts_chunk_pin *pins, u32 cap, u32 *npins,
			 u32 *out_len)
{
	if (inode->kind != DTS_KIND_REG)
		return 0;
	if (!inode->tree)
		return 0;
	return dts_tree_read_pinned(inode, offset, size, pins, cap, npins,
				    out_len);
}

int dts_file_write_mtime(struct dts_inode *inode, u64 offset, const u8 *data,
			 u32 len, u32 mtime_flags, u64 mtime_ns)
{
	struct timespec64 now;
	u64 end;
	int ret;

	if (!len)
		return 0;
	end = offset + len;
	if (end < offset || end > DTS_MAX_FILE_SIZE)
		return -EFBIG;
	if (inode->kind != DTS_KIND_REG)
		return -EINVAL;
	if (inode->snap_owned)
		return -EROFS;	/* volatile snapshot copies are frozen */
	if (!inode->tree)
		return -EIO;
	ret = dts_tree_write(inode, offset, data, len);
	if (ret)
		return ret;
	inode->generation++;
	mtime_flags &= DTFS_WRITE_FLAG_MTIME_MASK;
	if (mtime_flags == DTFS_WRITE_FLAG_KEEP_MTIME) {
		/* Delayed writeback: preserve explicit/client mtime & ctime. */
	} else if (mtime_flags == DTFS_WRITE_FLAG_SET_MTIME && mtime_ns) {
		inode->mtime_ns = mtime_ns;
		if (mtime_ns > inode->ctime_ns || !inode->ctime_ns)
			inode->ctime_ns = mtime_ns;
	} else {
		ktime_get_real_ts64(&now);
		inode->mtime_ns = timespec64_to_ns(&now);
		inode->ctime_ns = inode->mtime_ns;
	}
	dts_export_mark(inode);
	return 0;
}

int dts_file_write(struct dts_inode *inode, u64 offset, const u8 *data, u32 len)
{
	return dts_file_write_mtime(inode, offset, data, len, 0, 0);
}

int dts_file_truncate(struct dts_inode *inode, u64 size)
{
	struct timespec64 now;
	int ret;

	if (size > DTS_MAX_FILE_SIZE)
		return -EFBIG;
	if (inode->kind != DTS_KIND_REG)
		return -EINVAL;
	if (inode->snap_owned)
		return -EROFS;	/* volatile snapshot copies are frozen */
	if (!inode->tree)
		return -EIO;
	ret = dts_tree_truncate(inode, size);
	if (ret)
		return ret;
	inode->generation++;
	ktime_get_real_ts64(&now);
	inode->mtime_ns = timespec64_to_ns(&now);
	inode->ctime_ns = inode->mtime_ns;
	dts_export_mark(inode);
	return 0;
}

/*
 * B07 (2026-11-21): allocated blocks follow the extent tree, not the
 * logical size.  An unwritten hole occupies no storage, so GETATTR's block
 * count sums the stored chunk bytes of every mapped extent (a sub-granule
 * tail chunk contributes only its stored length) plus the data still held
 * in per-extent write buffers.  The old size-based caliber reported holes
 * as allocated and made sparse and dense files indistinguishable.
 * Caller holds inode->lock.
 */
u64 dts_inode_blocks(const struct dts_inode *inode)
{
	struct dts_inode *ino = (struct dts_inode *)inode;
	u64 bytes;

	/* Non-REG inodes have no extent tree: report the fast-symlink caliber
	 * (0), matching ext4 inline symlinks, instead of the old size-based
	 * round-up (2026-11-21 review: make the change explicit). */
	if (inode->kind != DTS_KIND_REG)
		return 0;
	if (!dts_tree_alloc_bytes(ino, &bytes))
		return DIV_ROUND_UP_ULL(bytes, 512);
	/* Hard walk error: never report a partial sum -- fall back to the
	 * conservative size-based caliber. */
	return DIV_ROUND_UP_ULL(round_up(inode->size, PAGE_SIZE), 512);
}

void dts_inode_free_data(struct dts_inode *inode)
{
	struct page *page;
	unsigned long index;

	{
		struct dts_xattr *xa, *xt;

		list_for_each_entry_safe(xa, xt, &inode->xattrs, node) {
			list_del(&xa->node);
			dts_budget_release(xa->charge);
			kfree(xa);
		}
	}

	switch (inode->kind) {
	case DTS_KIND_DIR: {
		struct dts_dirent *de, *tmp;

		list_for_each_entry_safe(de, tmp, &inode->u.dir.entries, node) {
			list_del(&de->node);
			list_del(&de->ck_node);
			dts_dirent_free(de);
		}
		/* B14 window 8: the name index dies with the directory. */
		kvfree(inode->u.dir.name_hash);
		inode->u.dir.name_hash = NULL;
		inode->u.dir.name_mask = 0;
		break;
	}
	case DTS_KIND_SYMLINK:
		if (inode->u.symlink.target) {
			dts_budget_release(inode->u.symlink.len + 1);
			kfree(inode->u.symlink.target);
			inode->u.symlink.target = NULL;
		}
		break;
	case DTS_KIND_REG:
		dts_tree_put(inode);
		break;
	case DTS_KIND_FIFO:
	case DTS_KIND_SOCK:
		xa_for_each(&inode->u.file.pages, index, page) {
			__free_page(page);
			dts_budget_release(PAGE_SIZE);
		}
		xa_destroy(&inode->u.file.pages);
		break;
	default:
		break;
	}
}
