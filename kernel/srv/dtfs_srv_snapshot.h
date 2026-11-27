/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * DTFS kernel-side volatile snapshot registry (DTF1 SNAPSHOT(45)).
 * Wire contract: dtf1_proto.h; design: prd/kernel-snapshot.md.
 */
#ifndef DTFS_SRV_SNAPSHOT_H
#define DTFS_SRV_SNAPSHOT_H

#include <linux/types.h>

/* Module init/exit.  Exit drops every registry entry and its counters; the
 * copied inodes are freed by dts_ns_exit() right after. */
int dts_snap_module_init(void);
void dts_snap_module_exit(void);

/* DTF1 SNAPSHOT(45) actions.  Replies are written into `out` (<= 24 bytes
 * except LIST, which needs the caller's frame buffer) and *out_len is set on
 * success.  `uid` is the authenticated connection identity (delete rights,
 * EPERM for non-creator non-root). */
int dts_snap_create(u32 uid, u64 src_ino, const char *name, u32 len,
		    u8 *out, u32 *out_len);
int dts_snap_list(u64 cursor, u32 max_entries, u8 *out, u32 capacity,
		  u32 *out_len);
int dts_snap_delete(u32 uid, const char *name, u32 len, u8 *out, u32 *out_len);
int dts_snap_clone(u64 dst_dir_ino, const char *name, u32 len,
		   const char *target, u32 tlen, u8 *out, u32 *out_len);

#endif /* DTFS_SRV_SNAPSHOT_H */
