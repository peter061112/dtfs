/* SPDX-License-Identifier: GPL-2.0 */
#ifndef DTFS_SRV_USAGE_H
#define DTFS_SRV_USAGE_H

#include <linux/types.h>

#include "dtf1_proto.h"

int dts_usage_init(void);
void dts_usage_exit(void);

/* Answer one USAGE(43) query: cached subtree bytes/files with a 60 s TTL.
 * @flags: DTFS_USAGE_REFRESH / DTFS_USAGE_WAIT; @wait_ms bounds the wait.
 * The caller owns @out; the reply always carries the current cache state. */
int dts_usage_query(u64 ino, u32 flags, u32 wait_ms,
		    struct dtfs_usage_reply *out);

#endif /* DTFS_SRV_USAGE_H */
