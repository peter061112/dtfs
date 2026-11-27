// SPDX-License-Identifier: GPL-2.0-only
/*
 * DTFS kernel-side CLONE(38): whole-file reflink.
 *
 * WIRE.md freezes the shape: source ino+fh in the request header, reserved
 * header fields zero, payload {dst_ino, dst_fh}.  The destination inode and
 * handle already exist (the client created them), so this handler adds no
 * namespace state at all: it validates both handles against the mount,
 * takes the two inode locks in a stable order and lets dts_tree_clone()
 * publish the source extent root in the destination tree (a root refcount
 * bump, no chunk I/O).  dts_tree_clone() copies src->size into dst; the
 * timestamps of the destination advance because its data changed.
 *
 * The destination is rewritten in place, so its handle must be writable:
 * an O_RDONLY destination handle is rejected with EBADF exactly like
 * WRITE(10).  A destination that already holds data is EBUSY (the clone
 * only allows empty targets).  The full errno contract, including the
 * handle-then-reaped ENOENT race and the client-side EOPNOTSUPP fallback,
 * is frozen in kernel/WIRE.md ("CLONE errno 契约").
 *
 * No namespace lock is held while the inode pair is manipulated: each inode
 * carries transient references from dts_inode_get(), so a concurrent unlink
 * cannot free either one under us, and a deterministic (ino-ordered) lock
 * order keeps two crossing clones from deadlocking.
 */
#include <linux/delay.h>
#include <linux/errno.h>
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/timekeeping.h>
#include <asm/unaligned.h>

#include "dtfs_srv.h"
#include "dtfs_srv_clone.h"
#include "dtfs_srv_tree.h"

/* Reap-aware reference put, mirroring proto.c's dts_put(): the reference was
 * taken outside ns_lock, so drop it under the write lock and let an inode
 * that lost its last name in the meantime be reaped. */
static void dts_clone_put(struct dts_inode *inode)
{
	if (!inode)
		return;
	down_write(&dtfs_srv.ns_lock);
	dts_inode_put_locked(inode);
	up_write(&dtfs_srv.ns_lock);
}

static void dts_clone_put2(struct dts_inode *a, struct dts_inode *b)
{
	down_write(&dtfs_srv.ns_lock);
	if (a)
		dts_inode_put_locked(a);
	if (b)
		dts_inode_put_locked(b);
	up_write(&dtfs_srv.ns_lock);
}

/* Test-only: widen the clone window so the VM size-refresh test can land a
 * concurrent append between the client's pre-RPC size snapshot and the
 * server's locked clone.  Runtime-writable (0644) so the guest test arms it
 * only around that subtest; clamped to 5 s.  Never set on a production
 * service. */
static unsigned int dts_param_clone_delay_ms;
module_param_named(clone_delay_ms, dts_param_clone_delay_ms, uint, 0644);
MODULE_PARM_DESC(clone_delay_ms, "test-only: milliseconds to delay CLONE handling (0..5000)");

int dts_op_clone(u64 mount_id, const struct dtfs_request *req,
		 const u8 *payload)
{
	struct dts_inode *src = NULL, *dst = NULL, *hino;
	struct timespec64 now;
	u64 src_ino = be64_to_cpu(req->ino);
	u64 src_fh = be64_to_cpu(req->fh);
	u64 dst_ino, dst_fh;
	u32 open_flags;
	int ret;

	/* Reserved header fields must be zero; the payload is exactly the
	 * frozen 16-byte destination pair. */
	if (be64_to_cpu(req->offset) || be64_to_cpu(req->size) ||
	    be32_to_cpu(req->flags))
		return -EINVAL;
	if (be32_to_cpu(req->payload_len) != sizeof(struct dtfs_clone_request))
		return -EINVAL;
	dst_ino = get_unaligned_be64(payload);
	dst_fh = get_unaligned_be64(payload + sizeof(__be64));
	if (!src_ino || !dst_ino)
		return -EINVAL;
	/* Test-only race window: the client's size snapshot was taken before
	 * this frame, so an append landing during the sleep is invisible to a
	 * snapshot-only mirror but must be seen by the post-CLONE GETATTR. */
	if (dts_param_clone_delay_ms)
		msleep(min_t(unsigned int, dts_param_clone_delay_ms, 5000));

	/* Both handles must belong to this mount and name their header inode.
	 * dts_handle_acquire() returns a transient inode reference. */
	ret = dts_handle_acquire(src_fh, src_ino, mount_id, &hino, &open_flags);
	if (ret)
		return ret;
	dts_clone_put(hino);
	ret = dts_handle_acquire(dst_fh, dst_ino, mount_id, &hino, &open_flags);
	if (ret)
		return ret;
	/* The destination is rewritten in place; a read-only handle must not
	 * authorize that, exactly like WRITE(10).  O_WRONLY and O_RDWR are
	 * both fine (the client opens O_WRONLY when it has no live handle). */
	if ((open_flags & O_ACCMODE) == O_RDONLY) {
		dts_clone_put(hino);
		return -EBADF;
	}
	dts_clone_put(hino);

	src = dts_inode_get(src_ino);
	dst = dts_inode_get(dst_ino);
	if (!src || !dst) {
		ret = -ENOENT;
		goto out;
	}
	if (src == dst || src->kind != DTS_KIND_REG ||
	    dst->kind != DTS_KIND_REG) {
		ret = -EINVAL;
		goto out;
	}
	if (dst->snap_owned) {
		ret = -EROFS;	/* volatile snapshot copies are frozen */
		goto out;
	}

	/* Stable lock order over the pair; the tree contract requires both
	 * inode locks around root manipulation. */
	if (src->ino < dst->ino) {
		mutex_lock(&src->lock);
		mutex_lock(&dst->lock);
	} else {
		mutex_lock(&dst->lock);
		mutex_lock(&src->lock);
	}
	/* A10-C1 barrier: buffered partial-granule writes on either side must be
	 * in the trees first.  Flushing dst also preserves the empty-destination
	 * contract: pending dst data publishes a root and dts_tree_clone answers
	 * EBUSY instead of silently overwriting buffered bytes. */
	ret = dts_tree_flush_wbufs(src);
	if (!ret)
		ret = dts_tree_flush_wbufs(dst);
	if (!ret)
		ret = dts_tree_clone(src, dst);
	if (!ret) {
		ktime_get_real_ts64(&now);
		dst->generation++;
		dst->mtime_ns = timespec64_to_ns(&now);
		dst->ctime_ns = dst->mtime_ns;
		/* PRD digest-xattr (D01-C5): CLONE rewrites the destination's
		 * data in place; a digest xattr on it is stale the moment the
		 * clone lands.  dst->lock is held, which is the same lock a
		 * concurrent SETXATTR takes. */
		dts_digest_xattr_drop(dst);
	}
	mutex_unlock(&src->lock);
	mutex_unlock(&dst->lock);

out:
	dts_clone_put2(src, dst);
	return ret;
}
