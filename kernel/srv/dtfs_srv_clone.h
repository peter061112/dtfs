/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * DTFS kernel-side CLONE(38): whole-file reflink (UC-032 A21).
 *
 * Frozen contract in kernel/WIRE.md (srv-wire2 lane): the source inode and
 * handle travel in the request header (ino/fh); header offset, size and flags
 * are reserved and must be zero; the 16-byte payload is
 * struct dtfs_clone_request { dst_ino, dst_fh }.  Both destination objects
 * were created by the client with its ordinary ops (CREATE + OPEN).  The
 * server only attaches the source's COW extent root to the destination
 * inode (O(1), no data copy); destination metadata stays what the client
 * created.  The reply payload is empty, like RENAME(14).
 */
#ifndef DTFS_SRV_CLONE_H
#define DTFS_SRV_CLONE_H

#include "dtf1_proto.h"

/*
 * Serve CLONE(38) for one request.  `payload` is the connection receive
 * buffer, already validated against payload_len by the caller's frame loop.
 * Returns 0 (empty reply) or a negative errno, aligned with kernel/WIRE.md
 * ("CLONE errno 契约"):
 *   EBADF  - source or destination handle does not belong to this mount or
 *            names a different inode; or the destination handle is not
 *            writable ((open_flags & O_ACCMODE) == O_RDONLY), the same rule
 *            WRITE(10) applies;
 *   EINVAL - reserved header fields or payload size wrong, zero source or
 *            destination ino, self-clone, or a non-regular inode on either
 *            side;
 *   EBUSY  - the destination tree already holds data (only empty targets
 *            are cloneable);
 *   ENOENT - both handles validated but an inode vanished (concurrent
 *            unlink/reap) before the inode lookup;
 *   plus the chunk-cache errors from dts_tree_clone().
 * The client-side EOPNOTSUPP fallback (CAPS bit5 not granted) never sends a
 * frame and therefore never reaches this handler.
 */
int dts_op_clone(u64 mount_id, const struct dtfs_request *req,
		 const u8 *payload);

#endif /* DTFS_SRV_CLONE_H */
