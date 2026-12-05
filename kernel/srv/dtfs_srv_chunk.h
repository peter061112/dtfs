/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * DTFS kernel-side content-addressed chunk store (M3).
 *
 * 契约由总装固定（2A/2E 双方按此实现，不得改签名）。实现见 dtfs_srv_chunk.c。
 */
#ifndef DTFS_SRV_CHUNK_H
#define DTFS_SRV_CHUNK_H

#include <linux/types.h>

/*
 * 引用语义：store 成功即持有一个引用（相同内容返回同一 cid 并为其加引用），
 * 每次 retain 再加一，put 释放一；最后一个引用释放后 chunk 被回收。
 * cid 0 恒表示失败/未知。单 chunk 上限 DTS_PAYLOAD_MAX（含）。
 * 全部入口可在进程上下文睡眠；读路径持共享锁，互相并发。
 */

int dts_chunk_init(void);
void dts_chunk_exit(void);

/* 写入 len 字节，返回内容寻址 chunk id（0 表示失败）。 */
u64 dts_chunk_store(const u8 *data, u32 len);

/* 同 dts_chunk_store，但用 *err 报告失败原因（-EBUSY = 预算瞬时耗尽，
 * 调用方应把可重试的背压传回线上，而不是笼统的 EIO）。 */
u64 dts_chunk_store_err(const u8 *data, u32 len, int *err);

/* 读取 chunk 内 [off, off+len) 到 out；*out_len 为实际长度。
 * off == size 时返回 0 且 *out_len == 0；off > size 返回 -ERANGE；
 * 未知 cid 返回 -ENOENT。
 */
int dts_chunk_read(u64 cid, u64 off, u32 len, u8 *out, u32 *out_len);

int dts_chunk_retain(u64 cid);
void dts_chunk_put(u64 cid);

/* chunk 的逻辑长度；未知 id 返回 0。 */
u64 dts_chunk_size(u64 cid);

/* M5 K1 export: copy the chunk's content identity (SHA-256 when the crypto
 * identity is active, otherwise the xxh64 fallback bytes).  Returns 0 on
 * success, -ENOENT for an unknown cid. */
int dts_chunk_ident_get(u64 cid, u8 *id, u32 *id_len);
/* True when content identities are SHA-256 (the only exportable identity). */
bool dts_chunk_sha256_ready(void);
/* Rank 6 (A10): active identity mode ("sha256"/"xxh64"), hash byte/call census
 * and descriptor-reuse proof (reused + allocated == calls under sha256). */
const char *dts_chunk_hash_mode(void);
u64 dts_chunk_stat_digest_calls(void);
u64 dts_chunk_stat_digest_reused(void);
u64 dts_chunk_stat_digest_allocated(void);
u64 dts_chunk_stat_hash_bytes(void);
/* A10 Rank 11 (zero-copy READ replies): pin a chunk's payload for a reply
 * that is sent directly from chunk memory instead of being copied into the
 * reply buffer.  The pin holds a descriptor reference and mem_pin>0, which is
 * exactly the payload-lifetime invariant dts_chunk_reclaim honours.  Release
 * with dts_chunk_unpin_mem() after the reply has been flushed to the socket.
 * Returns 0 on success, -EAGAIN when the cid is unknown, evicted (no memory
 * payload) or shorter than the requested [off, off+len) range. */
#define DTS_REPLY_MAX_PINS 32
struct dts_chunk_pin {
	void *chunk;		/* opaque struct dts_chunk * */
	const u8 *ptr;		/* pinned payload bytes */
	u32 len;
};
int dts_chunk_pin_mem(u64 cid, u32 off, u32 len, struct dts_chunk_pin *pin);
void dts_chunk_unpin_mem(struct dts_chunk_pin *pin);
/* Reply-direct census: replies (and bytes) served from pinned chunk memory. */
void dts_chunk_note_reply_direct(u32 bytes);
u64 dts_chunk_stat_reply_direct_ops(void);
u64 dts_chunk_stat_reply_direct_bytes(void);

/* A10 Rank 8 stage-1 chunk-lock census (per-CPU accumulators). */
u64 dts_chunk_stat_rlock_ops(void);
u64 dts_chunk_stat_rlock_ns(void);
u64 dts_chunk_stat_rlock_ns_max(void);
u64 dts_chunk_stat_wlock_ops(void);
u64 dts_chunk_stat_wlock_ns(void);
u64 dts_chunk_stat_wlock_ns_max(void);
u64 dts_chunk_stat_read_unlocked_ops(void);
u64 dts_chunk_stat_read_unlocked_bytes(void);
u64 dts_chunk_stat_put_deferred(void);
u64 dts_chunk_stat_put_blocked(void);
u64 dts_chunk_stat_store_reserved(void);
/* A10 Rank 8 full-stage contention bench (test_hooks only): run <threads>
 * kernel workers x <ops> 4 KiB store/read/put rounds against the chunk
 * store, each op verifying its own read-back.  0 on success, -ENODEV before
 * init, -EINVAL on bad bounds, -ENOMEM when a worker cannot start;
 * *mismatches counts failed or mismatching ops. */
int dts_chunk_bench(u32 threads, u32 ops, u32 *mismatches);
u64 dts_chunk_stat_bench_runs(void);
u64 dts_chunk_stat_bench_ops(void);
u64 dts_chunk_stat_bench_errors(void);
/* Deterministic disjoint-shard de-serialization proof (test_hooks only):
 * hold one cid's chunk write lock for @hold_ms and time a store whose cid
 * maps to a different shard (must not wait once the lock is sharded) and one
 * that maps to the same shard (must still wait in both modes).  The last
 * run's probe times are exported as chunk_bench_disjoint_ns / same_ns. */
int dts_chunk_bench_overlap(u32 hold_ms, u64 *disjoint_ns, u64 *same_ns);
u64 dts_chunk_stat_overlap_runs(void);
u64 dts_chunk_stat_overlap_errors(void);
u64 dts_chunk_stat_disjoint_ns(void);
u64 dts_chunk_stat_same_ns(void);
/* A13 H2 export: descriptor state (meta_charge/mem_charge too) of a live
 * chunk.  0 on success, -ENOENT for an unknown cid. */
int dts_chunk_state_get(u64 cid, u32 *state, u32 *refs, u64 *disk_off,
			u64 *meta_charge, u64 *mem_charge);

/* 存活 chunk 的唯一副本数据字节数 / 条数（不含结构开销）。 */
u64 dts_chunk_stat_bytes(void);
u64 dts_chunk_stat_count(void);
u64 dts_chunk_stat_mag_bytes(void);

/* 供集成阶段在 VM 内验证（模块参数或 proc 触发）。 */
int dts_chunk_selftest(void);

/* Drain any deferred last-put chunk releases before state export. */
void dts_chunk_flush_deferred(void);

#endif /* DTFS_SRV_CHUNK_H */

/* Local disk tier accounting (see prd/kernel-server-local-cache.md). */
u64 dts_chunk_stat_mem_bytes(void);		/* resident payload bytes */
u64 dts_chunk_stat_evictions(void);
u64 dts_chunk_stat_evicted_bytes(void);
u64 dts_chunk_stat_writebacks(void);
u64 dts_chunk_stat_writeback_failures(void);
u64 dts_chunk_stat_disk_full_bypass(void);
u64 dts_chunk_stat_gate_bypass(void);		/* disk lane gated; kept memory-only */
u64 dts_chunk_stat_promotions(void);		/* ON_DISK chunks re-attached to memory */
u64 dts_chunk_stat_io_errors(void);
u64 dts_chunk_stat_reclaims(void);
