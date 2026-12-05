/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * DTFS hot-upgrade arbiter (A13 H3 skeleton): the resident module that
 * owns the slot registry, the blob/handle tables, the per-activation epoch
 * counter and the handover state machine described in
 * doc/design/srv-hot-upgrade.md §3–§4.
 *
 * H3 scope: two slots in one kernel, one handover (park → export → import
 * → adopt → activate → commit → retire), listener/connection ownership
 * tokens, half-frame transfer.  The test-only /proc/dtfs-srv-arbiter
 * files drive it; the generic-netlink commands 7–12, /dev evidence,
 * per-epoch counter blocks, stage watchdogs and abort injection are H4/H8.
 */
#ifndef DTFS_SRV_ARBITER_H
#define DTFS_SRV_ARBITER_H

#include "dtfs_srv_abi.h"

/* retire() reason codes shared between the arbiter and managed slots. */
#define DTFS_ARB_RETIRE_HANDOVER 1U
#define DTFS_ARB_RETIRE_SHUTDOWN 2U

/* The arbiter's exported upcall table (EXPORT_SYMBOL_GPL in
 * dtfs_srv_arbiter.c); slots discover it with symbol_get() and never link
 * against it. */
extern struct dtfs_arbiter_ops_v1 dtfs_core_ops_v1;

#endif /* DTFS_SRV_ARBITER_H */
