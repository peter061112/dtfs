/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * DTFS kernel server local disk chunk store API (dtfs_srv local-cache).
 *
 * The disk half of prd/kernel-server-local-cache.md: offset allocation over
 * one preallocated O_DIRECT cache file, bounded IO with caller-side timeout,
 * and explicit accounting. The chunk store attaches here; this layer never
 * decides eviction or durability.
 */
#ifndef DTFS_SRV_CACHE_H
#define DTFS_SRV_CACHE_H

#include <linux/types.h>

void dts_host_bw_pace_disk(size_t bytes);

struct dts_cache_stats {
	u64 capacity_bytes;
	u64 used_bytes;
	u64 free_bytes;
	u64 chunks;
	u64 reads;
	u64 writes;
	u64 read_bytes;
	u64 write_bytes;
	u64 errors;
	u64 timeouts;
	u64 index_cap_bytes;
	u64 index_used_bytes;
	bool gated;
	u64 gate_trips;
	u64 gate_probe_ok;
	u64 gate_probe_failures;
};

/* Open/preallocate the cache (module params) and start the bounded IO pool.
 * Returns 0 with the cache disabled when cache_bytes is 0.  The self-test runs
 * in dts_cache_finalize_init(), which the module init calls as its LAST step
 * (H26), so no fallible init step can follow a possibly-stuck selftest IO. */
int dts_cache_init(void);
/* Run the optional self-test (cache_selftest=1).  A mismatch fails init; a
 * selftest IO stuck on a hung disk quarantines the cache and lets the module
 * continue memory-only.  Test-only failure injection:
 * cache_test_fail_finalize=1 fails init after a passing self-test. */
int dts_cache_finalize_init(void);
/* Bounded teardown for the module-init failure cascade (H26): cancels works
 * that never started and never drains a workqueue with IO still in flight;
 * full synchronous teardown only when no IO is outstanding. */
void dts_cache_abort_init(void);
void dts_cache_exit(void);
bool dts_cache_enabled(void);

/* Allocate/free one 4 KiB-aligned run sized to round_up(len, 4 KiB).
 * len is 1..1 MiB; len > 1 MiB is rejected. ENOSPC means the disk budget is
 * exhausted (caller maps it to EBUSY backpressure). */
int dts_cache_alloc(u32 len, u64 *off);
void dts_cache_free(u64 off, u32 len);

/* In-memory chunk-descriptor/index budget (module param cache_index_bytes,
 * default 256 MiB).  Charged in addition to the data budget so a namespace
 * of tiny chunks cannot grow descriptors without bound.  0 = not enforced. */
int dts_cache_index_reserve(u64 bytes);
void dts_cache_index_release(u64 bytes);

/* ---- disk health gate -------------------------------------------------
 * After cache_gate_fail_threshold consecutive writeback IO failures the disk
 * lane is paused: no new disk slots are allocated and writebacks are not
 * queued (writes stay memory-only and never fail because of the disk).  Once
 * cache_gate_cooldown_ms has elapsed exactly one writeback is admitted as a
 * probe; success reopens the lane, failure re-arms the cooldown.  Reads of
 * ON_DISK chunks keep their bounded per-IO timeout regardless.
 */
bool dts_cache_disk_accepting(void);	/* may new disk slots be allocated? */
bool dts_cache_wb_admit(void);		/* may a writeback be queued (or is this the probe)? */
void dts_cache_wb_result(int io_ret);	/* worker feedback after a real IO attempt */
void dts_cache_wb_skipped(void);	/* admitted job that never issued IO */
unsigned int dts_cache_gate_cooldown_ms(void);

/* O_DIRECT read/write of [off, off+len) through the bounded IO pool.  The
 * cache layer copies the caller's bytes into (write) or out of (read) a
 * job-owned buffer, so the caller may reuse or free its own buffer as soon
 * as this returns.  The caller waits at most cache_io_timeout_ms; on
 * -ETIMEDOUT the IO may still be in flight in a worker, but it only touches
 * the owned buffer, and the disk slot stays protected against recycling until
 * the IO actually completes. */
int dts_cache_pwrite(u64 off, const void *buf, u32 len);
int dts_cache_pread(u64 off, void *buf, u32 len);

void dts_cache_stats(struct dts_cache_stats *out);

/* Write/read/verify 4K, 64K, 256K and 1 MiB entries (including the unaligned
 * caller-buffer bounce path) and prove the allocator has no leak. Called at
 * module init when cache_selftest=1. */
int dts_cache_selftest(void);

#endif /* DTFS_SRV_CACHE_H */

/* Writeback worker count from cache_writeback_workers (1..8). */
unsigned int dts_cache_writeback_workers(void);
