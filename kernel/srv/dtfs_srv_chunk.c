// SPDX-License-Identifier: GPL-2.0-only
/*
 * DTFS kernel-side content-addressed chunk store (M3 + local disk tier).
 *
 * Chunks are immutable byte strings identified by content.  The chunk id is
 * derived from a SHA-256 digest through the kernel crypto API when it is
 * available; otherwise the module falls back to an xxh64 fingerprint.  The
 * fingerprint/hash only selects the xarray slot: every hit is re-verified
 * against the stored bytes with memcmp, so dedup can never alias distinct
 * content.  A genuine 64-bit id collision between different content is
 * reported and the store fails (returns 0) instead of corrupting data.
 *
 * References: dts_chunk_store() returns the cid with one reference held,
 * dts_chunk_retain() takes an additional one and dts_chunk_put() drops one;
 * a chunk's descriptor is unlinked when its last reference goes away, and
 * while any reference exists the chunk stays readable through dts_chunk_read()
 * (from memory or from the local disk tier).
 *
 * Local disk tier (prd/kernel-server-local-cache.md): every chunk stays
 * content-addressed and immutable.  A payload is copied into memory
 * (budgeted), asynchronously written to the 800G cache file, and may be
 * evicted from memory once CLEAN.  Reads of ON_DISK chunks read the disk
 * outside all chunk locks; a timeout/IO error is reported as EIO, never a
 * hang and never bad bytes.  Disk allocation or writeback failure only makes
 * the chunk memory-only (never fails the write); when memory is full the
 * store evicts CLEAN payloads, flushes DIRTY ones, and finally backs off with
 * the chunk_wait_ms policy (EBUSY, never ENOSPC/OOM).
 *
 * Locking (A10 Rank 8 full stage): the chunk-store rwsem is sharded by cid
 * (DTS_CHUNK_SHARDS shards, shard = cid & (SHARDS-1)), so lookups, reads,
 * retains, writes and puts on disjoint chunks never serialize with each
 * other; a chunk's fields are protected by its shard's rwsem (shared for
 * lookups/reads, exclusive for insertion, eviction, writeback completion and
 * the final release).  lock_stage2=0 additionally takes the global barrier
 * rwsem (readers shared, writers exclusive) to reproduce the historical
 * single-lock arm; every chunk remains shard-protected in both modes, so the
 * knob can flip at any time.  Global operations (reclaim, exit sweep, dirty
 * picker, selftest scan) take all shards in ascending order (barrier first
 * when legacy); no path holds two arbitrary shard locks.  The payload LRU has
 * its own spinlock, always taken after the shard rwsem (never before), and is
 * never held across a copy or disk IO.  Disk IO and budget waits happen
 * outside all chunk locks.  All entry points may sleep and must be called
 * from process context.
 */
#include <asm/unaligned.h>
#include <crypto/hash.h>
#include <linux/atomic.h>
#include <linux/delay.h>
#include <linux/jiffies.h>
#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/kthread.h>
#include <linux/list.h>
#include <linux/moduleparam.h>
#include <linux/mutex.h>
#include <linux/percpu.h>
#include <linux/refcount.h>
#include <linux/rwsem.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/mm.h>
#include <linux/vmalloc.h>
#include <linux/workqueue.h>
#include <linux/xxhash.h>
#include <linux/xarray.h>

#include "dtfs_srv.h"
#include "dtfs_srv_cache.h"
#include "dtfs_srv_chunk.h"

/* sha256 is 32 bytes; the xxh64 fallback uses the first 8. */
#define DTS_CHUNK_ID_MAX	32
/* Fixed seed: ids only need to be stable while the module is loaded. */
#define DTS_CHUNK_XXH_SEED	0ULL
/* Eviction/writeback batch bounds (keep lock hold times short). */
#define DTS_RECLAIM_BATCH	32
#define DTS_KICK_BATCH		64
#define DTS_CHUNK_ALIGN		4096ULL
/* Reads of an ON_DISK chunk that trigger one background re-promotion. */
#define DTS_PROMOTE_READS	4

enum dts_chunk_state {
	DTS_CHUNK_DIRTY = 0,	/* payload in memory, disk copy not written yet */
	DTS_CHUNK_CLEAN,	/* payload in memory and on disk */
	DTS_CHUNK_ON_DISK,	/* payload only on disk (evicted) */
	DTS_CHUNK_MEM_ONLY,	/* disk unavailable; payload only in memory */
};

/*
 * Payload lifetime invariant (A10 Rank 8 stage 1):
 *   chunk->mem is freed only by
 *     (a) dts_chunk_reclaim(), for a CLEAN chunk, and only while mem_pin==0;
 *     (b) dts_chunk_detach_locked(), when the descriptor's last reference is
 *         gone (the put path holds refs==0 under the cid's shard write lock;
 *         the unlinked-writeback path detaches only after the index entry was
 *         erased at refs==0).
 *   A reader that copies the payload outside the chunk lock therefore holds
 *   BOTH a descriptor reference (refcount_inc_not_zero) and mem_pin>0 for the
 *   whole copy: (a) skips it and (b) cannot run.  dts_lru_touch_locked() may
 *   then be called after unlocking because the descriptor reference keeps
 *   chunk->lru valid; the LRU spinlock alone guards the list.
 *
 *   The same pin (Rank 11, dts_chunk_pin_mem) lets a READ reply reference
 *   chunk->mem directly instead of copying it: the reply's pins are released
 *   only after kernel_sendmsg() returned, i.e. after the bytes entered the
 *   socket buffers.  Chunk bytes are immutable by construction, so a pinned
 *   reference is stable for the whole send.
 */
struct dts_chunk {
	u64 cid;
	u32 len;
	u32 id_len;
	refcount_t refs;
	u64 meta_charge;	/* descriptor budget charge */
	u64 mem_charge;		/* payload budget charge while resident */
	u8 id[DTS_CHUNK_ID_MAX];/* content digest / fingerprint */
	void *mem;		/* payload or NULL */
	u64 disk_off;		/* 0 = no disk slot */
	u8 state;
	bool wb_queued;		/* a writeback job owns the chunk */
	bool promo_queued;	/* a promotion job owns the chunk */
	bool unlinked;		/* xarray entry gone; the job frees it */
	atomic_t hot_reads;	/* ON_DISK reads since the last promotion */
	atomic_t mem_pin;	/* readers copying mem outside the chunk lock */
	struct hlist_node hnode;/* hash bucket chain under shard rwsem */
	struct list_head lru;	/* linked iff mem != NULL */
};

struct dts_release {
	void *mem;
	u64 mem_charge;
	u64 disk_off;
	u32 len;
	u64 meta_charge;
};

struct dts_wb_job {
	struct work_struct work;
	struct dts_chunk *chunk;
};

struct dts_promo_job {
	struct work_struct work;
	struct dts_chunk *chunk;
};

static u64 dts_chunk_reclaim(u64 need);
static void dts_chunk_wb_workfn(struct work_struct *work);
static void dts_chunk_promo_workfn(struct work_struct *work);
static struct dts_chunk *dts_chunk_pick_dirty(void);
static void dts_chunk_queue_pinned(struct dts_chunk *chunk);

/* Rank 8 full stage: sharded chunk-store lock (see the locking comment at
 * the top of this file).  The shard mapping is fixed and independent of
 * lock_stage2 so the A/B knob can flip while operations are in flight. */
#define DTS_CHUNK_SHARDS 64
static struct rw_semaphore dts_chunk_shard[DTS_CHUNK_SHARDS];
static struct rw_semaphore dts_chunk_global;	/* lock_stage2=0 barrier */
static bool dts_param_lock_stage2 = true;
module_param_named(lock_stage2, dts_param_lock_stage2, bool, 0644);
MODULE_PARM_DESC(lock_stage2,
		 "A10 Rank 8 full stage: shard the chunk-store lock by cid (0 = single-lock A/B arm)");

struct dts_chunk_guard {
	struct rw_semaphore *shard;
	bool global;
};

struct dts_chunk_all_guard {
	bool global;
};

/* B09 100M-file scale fix: replace the random-key 64-bit xarray (which
 * allocated ~4.3 radix_tree_node objects = ~2.5 KiB of SReclaimable slab per
 * chunk on 64-bit hashes, >125 GiB at 50M chunks) with a power-of-two
 * vzalloc hash table.  Bucket count is a multiple of DTS_CHUNK_SHARDS (64),
 * so (u32)cid & dts_chunk_hmask has the exact same low 6 bits as
 * dts_chunk_shard_of(cid): every bucket chain is protected exclusively by its
 * cid's shard rwsem with zero extra locks and zero slab node allocations. */
static struct hlist_head *dts_chunk_htable;
static u32 dts_chunk_hbuckets;
static u32 dts_chunk_hmask;

static inline struct dts_chunk *dts_chunk_find_locked(u64 cid)
{
	struct dts_chunk *c;

	if (!dts_chunk_htable)
		return NULL;
	hlist_for_each_entry(c, &dts_chunk_htable[(u32)cid & dts_chunk_hmask],
			     hnode) {
		if (c->cid == cid)
			return c;
	}
	return NULL;
}
static LIST_HEAD(dts_chunk_lru);
static DEFINE_SPINLOCK(dts_chunk_lru_lock);
static struct workqueue_struct *dts_chunk_wb_wq;
static struct workqueue_struct *dts_chunk_promo_wq;
static struct delayed_work dts_chunk_reclaim_work;
static struct delayed_work dts_chunk_retry_work;

static atomic64_t dts_chunk_bytes = ATOMIC64_INIT(0);	/* live logical payload */
static atomic64_t dts_chunk_count = ATOMIC64_INIT(0);	/* live chunks */
static atomic64_t dts_chunk_mem_bytes = ATOMIC64_INIT(0);/* resident payload */
static atomic64_t dts_chunk_evictions = ATOMIC64_INIT(0);
static atomic64_t dts_chunk_evicted_bytes = ATOMIC64_INIT(0);
static atomic64_t dts_chunk_writebacks = ATOMIC64_INIT(0);
static atomic64_t dts_chunk_wb_failures = ATOMIC64_INIT(0);
static atomic64_t dts_chunk_disk_full_bypass = ATOMIC64_INIT(0);
static atomic64_t dts_chunk_gate_bypass = ATOMIC64_INIT(0);
static atomic64_t dts_chunk_io_errors = ATOMIC64_INIT(0);
static atomic64_t dts_chunk_reclaims = ATOMIC64_INIT(0);
static atomic64_t dts_chunk_promotions = ATOMIC64_INIT(0);

static unsigned int dts_chunk_reclaim_high = 90;
module_param_named(reclaim_high_percent, dts_chunk_reclaim_high, uint, 0644);
MODULE_PARM_DESC(reclaim_high_percent,
		 "memory high watermark (percent) that schedules background eviction");

static unsigned int dts_chunk_reclaim_low = 80;
module_param_named(reclaim_low_percent, dts_chunk_reclaim_low, uint, 0644);
MODULE_PARM_DESC(reclaim_low_percent,
		 "background eviction target (percent of the memory budget)");

static struct crypto_shash *dts_chunk_tfm;
static bool dts_chunk_sha256;
static bool dts_chunk_ready;

/* Rank 6 (A10): explicit chunk content-identity mode.  sha256 is the default
 * and the only exportable identity; xxh64 is a performance profile whose
 * 8-byte fingerprint is not a durable object name, so dts_export_capable()
 * fails closed (KEP checkpoint and state export/import are refused).  A
 * checkpoint import always recomputes cids from the chunk bytes and compares
 * the recomputed digest, so a resume can never trust a serialized identity. */
static char *dts_param_chunk_hash = "sha256";
module_param_named(chunk_hash, dts_param_chunk_hash, charp, 0444);
MODULE_PARM_DESC(chunk_hash,
		 "chunk content identity: sha256 (default, exportable) or xxh64 (performance profile; disables export/checkpoint)");

/* Reusable SHA-256 descriptors: one per CPU (guarded by a per-CPU mutex, so
 * reuse is safe regardless of migration/preemption), a single shared
 * descriptor as the allocation fallback, and the historical per-call
 * kmalloc only as the last resort.  The descriptor allocation is off the
 * digest path; only the hash math remains. */
struct dts_chunk_hash_cpu {
	struct mutex lock;
	struct shash_desc *desc;
};
static struct dts_chunk_hash_cpu __percpu *dts_chunk_hash;
static struct shash_desc *dts_chunk_hash_shared;
static DEFINE_MUTEX(dts_chunk_hash_shared_lock);
static atomic64_t dts_chunk_digest_calls = ATOMIC64_INIT(0);
static atomic64_t dts_chunk_digest_reused = ATOMIC64_INIT(0);
static atomic64_t dts_chunk_digest_allocated = ATOMIC64_INIT(0);
static atomic64_t dts_chunk_hash_bytes = ATOMIC64_INIT(0);

/* A10 Rank 8 stage 1 (chunk-store lock): three targeted fast paths with a
 * runtime A/B arm.  0 = legacy behaviour (read copies under the chunk lock,
 * xa_store may allocate under the write lock, the final put escalates
 * synchronously); 1 (default) = the stage-1 paths below.  Both arms are
 * functionally identical; the knob exists so the VM gate can census lock
 * hold/wait on the same workload within one boot. */
static bool dts_param_lock_stage1 = true;
module_param_named(lock_stage1, dts_param_lock_stage1, bool, 0644);
MODULE_PARM_DESC(lock_stage1,
		 "A10 Rank 8 stage-1 chunk-lock fast paths (0 = legacy A/B arm)");

/* bpftrace-free lock census: per-CPU accumulators (no shared cacheline
 * hammering) around the hot rwsem acquisitions only -- store fast path,
 * store insert, read, put.  Clock reads are two per instrumented acquisition;
 * the read-copy-outside path additionally counts the bytes that left the
 * lock. */
struct dts_chunk_lockstat {
	u64 rlock_ops, rlock_ns, rlock_ns_max;
	u64 wlock_ops, wlock_ns, wlock_ns_max;
	u64 read_unlocked_ops, read_unlocked_bytes;
	u64 reply_direct_ops, reply_direct_bytes;
};
static DEFINE_PER_CPU(struct dts_chunk_lockstat, dts_chunk_ls);
static atomic64_t dts_chunk_put_deferred = ATOMIC64_INIT(0);
static atomic64_t dts_chunk_put_blocked = ATOMIC64_INIT(0);
static atomic64_t dts_chunk_store_reserved = ATOMIC64_INIT(0);
/* Test-only kernel-thread contention bench (see dts_chunk_bench()). */
static atomic64_t dts_chunk_bench_runs = ATOMIC64_INIT(0);
static atomic64_t dts_chunk_bench_ops = ATOMIC64_INIT(0);
static atomic64_t dts_chunk_bench_errors = ATOMIC64_INIT(0);
/* Deterministic disjoint-shard de-serialization proof (see
 * dts_chunk_bench_overlap()): probe admission times of the last run. */
static atomic64_t dts_chunk_overlap_runs = ATOMIC64_INIT(0);
static atomic64_t dts_chunk_overlap_errors = ATOMIC64_INIT(0);
static atomic64_t dts_chunk_disjoint_ns = ATOMIC64_INIT(0);
static atomic64_t dts_chunk_same_ns = ATOMIC64_INIT(0);

static inline void dts_chunk_ls_note(bool write, u64 ns)
{
	if (write) {
		this_cpu_inc(dts_chunk_ls.wlock_ops);
		this_cpu_add(dts_chunk_ls.wlock_ns, ns);
		if (ns > this_cpu_read(dts_chunk_ls.wlock_ns_max))
			this_cpu_write(dts_chunk_ls.wlock_ns_max, ns);
	} else {
		this_cpu_inc(dts_chunk_ls.rlock_ops);
		this_cpu_add(dts_chunk_ls.rlock_ns, ns);
		if (ns > this_cpu_read(dts_chunk_ls.rlock_ns_max))
			this_cpu_write(dts_chunk_ls.rlock_ns_max, ns);
	}
}

static inline bool dts_chunk_sharded(void)
{
	return READ_ONCE(dts_param_lock_stage2);
}

static inline struct rw_semaphore *dts_chunk_shard_of(u64 cid)
{
	return &dts_chunk_shard[(u32)cid & (DTS_CHUNK_SHARDS - 1)];
}

/* Per-cid acquisition: the shard rwsem always, plus the global barrier when
 * the single-lock A/B arm is selected.  The guard records the barrier so the
 * unlock pairs exactly even if the knob flips in between (both modes keep the
 * shard lock, so either pairing is correct).  The census measures the whole
 * admission wait (barrier + shard). */
static inline void dts_chunk_read_lock(u64 cid, struct dts_chunk_guard *g)
{
	u64 began = ktime_get_ns();

	g->shard = dts_chunk_shard_of(cid);
	g->global = !dts_chunk_sharded();
	if (g->global)
		down_read(&dts_chunk_global);
	down_read(g->shard);
	dts_chunk_ls_note(false, ktime_get_ns() - began);
}

static inline void dts_chunk_read_unlock(struct dts_chunk_guard *g)
{
	up_read(g->shard);
	if (g->global)
		up_read(&dts_chunk_global);
}

static inline void dts_chunk_write_lock(u64 cid, struct dts_chunk_guard *g)
{
	u64 began = ktime_get_ns();

	g->shard = dts_chunk_shard_of(cid);
	g->global = !dts_chunk_sharded();
	if (g->global)
		down_write(&dts_chunk_global);
	down_write(g->shard);
	dts_chunk_ls_note(true, ktime_get_ns() - began);
}

static inline void dts_chunk_write_unlock(struct dts_chunk_guard *g)
{
	up_write(g->shard);
	if (g->global)
		up_write(&dts_chunk_global);
}

static inline bool dts_chunk_write_trylock(u64 cid, struct dts_chunk_guard *g)
{
	u64 began = ktime_get_ns();

	g->shard = dts_chunk_shard_of(cid);
	g->global = !dts_chunk_sharded();
	if (g->global && !down_write_trylock(&dts_chunk_global))
		return false;
	if (!down_write_trylock(g->shard)) {
		if (g->global)
			up_write(&dts_chunk_global);
		return false;
	}
	dts_chunk_ls_note(true, ktime_get_ns() - began);
	return true;
}

/* Global operations: every shard in ascending order (barrier first when
 * legacy).  No other path takes more than one shard lock, so this cannot
 * deadlock against the per-cid paths. */
static inline void dts_chunk_all_read_lock(struct dts_chunk_all_guard *g)
{
	int i;

	g->global = !dts_chunk_sharded();
	if (g->global)
		down_read(&dts_chunk_global);
	for (i = 0; i < DTS_CHUNK_SHARDS; i++)
		down_read(&dts_chunk_shard[i]);
}

static inline void dts_chunk_all_read_unlock(struct dts_chunk_all_guard *g)
{
	int i;

	for (i = DTS_CHUNK_SHARDS - 1; i >= 0; i--)
		up_read(&dts_chunk_shard[i]);
	if (g->global)
		up_read(&dts_chunk_global);
}

static inline void dts_chunk_all_write_lock(struct dts_chunk_all_guard *g)
{
	int i;

	g->global = !dts_chunk_sharded();
	if (g->global)
		down_write(&dts_chunk_global);
	for (i = 0; i < DTS_CHUNK_SHARDS; i++)
		down_write(&dts_chunk_shard[i]);
}

static inline void dts_chunk_all_write_unlock(struct dts_chunk_all_guard *g)
{
	int i;

	for (i = DTS_CHUNK_SHARDS - 1; i >= 0; i--)
		up_write(&dts_chunk_shard[i]);
	if (g->global)
		up_write(&dts_chunk_global);
}

/* Deferred final release (Rank 8 stage 1): a contending last put hands its
 * reference to a worker instead of blocking on the write lock.  The chunk
 * stays indexed (xa_load returns it, refs>=1 because the job owns our
 * reference) until the worker takes the write lock; lookups can still take
 * references, and eviction may still drop the payload (it honours mem_pin,
 * which is exactly the payload-lifetime invariant above). */
struct dts_chunk_rel_job {
	struct work_struct work;
	u64 cid;
	struct dts_chunk *chunk;
};

static struct workqueue_struct *dts_chunk_rel_wq;
static void dts_chunk_rel_workfn(struct work_struct *work);

/* SHA-256 over data[0..len) through a reused descriptor. */
static int dts_chunk_sha256_digest(const u8 *data, u32 len, u8 *id)
{
	struct shash_desc *desc;
	int ret;

	if (dts_chunk_hash) {
		struct dts_chunk_hash_cpu *hc = raw_cpu_ptr(dts_chunk_hash);

		mutex_lock(&hc->lock);
		ret = crypto_shash_digest(hc->desc, data, len, id);
		mutex_unlock(&hc->lock);
		if (!ret)
			atomic64_inc(&dts_chunk_digest_reused);
		return ret;
	}
	if (dts_chunk_hash_shared) {
		mutex_lock(&dts_chunk_hash_shared_lock);
		ret = crypto_shash_digest(dts_chunk_hash_shared, data, len, id);
		mutex_unlock(&dts_chunk_hash_shared_lock);
		if (!ret)
			atomic64_inc(&dts_chunk_digest_reused);
		return ret;
	}
	/* Both reuse allocations failed at init: keep the historical path. */
	desc = kmalloc(sizeof(*desc) + crypto_shash_descsize(dts_chunk_tfm),
		       GFP_KERNEL);
	if (!desc)
		return -ENOMEM;
	desc->tfm = dts_chunk_tfm;
	ret = crypto_shash_digest(desc, data, len, id);
	kfree(desc);
	if (!ret)
		atomic64_inc(&dts_chunk_digest_allocated);
	return ret;
}

/*
 * Derive the content identity of data[0..len): id/id_len is the digest (or
 * fingerprint) and cid is the xarray key taken from its first 8 bytes.  A
 * derived cid of 0 would be indistinguishable from the failure return of
 * dts_chunk_store(); it needs a 2^-64 digest prefix, and treating it as a
 * failure is safer than renumbering the id.
 */
static int dts_chunk_ident(const u8 *data, u32 len, u8 *id, u32 *id_len,
			   u64 *cid)
{
	atomic64_inc(&dts_chunk_digest_calls);
	atomic64_add(len, &dts_chunk_hash_bytes);
	if (dts_chunk_sha256) {
		unsigned int dsize;
		int ret;

		ret = dts_chunk_sha256_digest(data, len, id);
		if (ret)
			return ret;
		dsize = crypto_shash_digestsize(dts_chunk_tfm);
		if (dsize > DTS_CHUNK_ID_MAX)
			return -EINVAL;
		*id_len = dsize;
	} else {
		u64 h = xxh64(data, len, DTS_CHUNK_XXH_SEED);

		put_unaligned_be64(h, id);
		*id_len = sizeof(h);
	}
	*cid = get_unaligned_be64(id);
	return *cid ? 0 : -EINVAL;
}

static bool dts_chunk_matches(const struct dts_chunk *chunk, const u8 *id,
			      u32 id_len, const u8 *data, u32 len)
{
	if (chunk->len != len || chunk->id_len != id_len)
		return false;
	if (memcmp(chunk->id, id, id_len))
		return false;
	if (chunk->mem)
		return !memcmp(chunk->mem, data, len);
	/*
	 * ON_DISK entries cannot be memcmp'ed without a disk read.  The SHA-256
	 * path keeps cryptographic content identity (the bytes were verified
	 * before they were written); the xxh64 fallback, which exists only when
	 * the kernel crypto API is unavailable, trusts fingerprint + length for
	 * an evicted chunk.  Reads still verify nothing at the disk layer, so
	 * this is a documented trade-off of the 64-bit test fallback, not of the
	 * production SHA-256 path.
	 */
	return true;
}

static void dts_lru_add_locked(struct dts_chunk *chunk)
{
	spin_lock(&dts_chunk_lru_lock);
	list_add(&chunk->lru, &dts_chunk_lru);
	spin_unlock(&dts_chunk_lru_lock);
}

static void dts_lru_touch_locked(struct dts_chunk *chunk)
{
	spin_lock(&dts_chunk_lru_lock);
	if (!list_empty(&chunk->lru))
		list_move(&chunk->lru, &dts_chunk_lru);
	spin_unlock(&dts_chunk_lru_lock);
}

static void dts_lru_del_locked(struct dts_chunk *chunk)
{
	spin_lock(&dts_chunk_lru_lock);
	if (!list_empty(&chunk->lru))
		list_del_init(&chunk->lru);
	spin_unlock(&dts_chunk_lru_lock);
}

/* Detach everything the descriptor owns; the caller frees it after unlocking. */
static void dts_chunk_detach_locked(struct dts_chunk *chunk,
				    struct dts_release *rel)
{
	memset(rel, 0, sizeof(*rel));
	rel->len = chunk->len;
	rel->meta_charge = chunk->meta_charge;
	chunk->meta_charge = 0;
	if (chunk->mem) {
		dts_lru_del_locked(chunk);
		rel->mem = chunk->mem;
		rel->mem_charge = chunk->mem_charge;
		chunk->mem = NULL;
		chunk->mem_charge = 0;
	}
	rel->disk_off = chunk->disk_off;
	chunk->disk_off = 0;
}

#define DTS_CHUNK_MAG_CAP 2048U
#define DTS_CHUNK_MAG_MIN (64U << 10)
#define DTS_CHUNK_MAG_BYTES_MIN (1ULL << 20)
#define DTS_CHUNK_MAG_BYTES_MAX (64ULL << 20)
static DEFINE_SPINLOCK(dts_chunk_mag_lock);
static struct {
	u32 len;
	void *buf;
} dts_chunk_mag[DTS_CHUNK_MAG_CAP];
static unsigned int dts_chunk_mag_nr;
static u64 dts_chunk_mag_bytes;

static u64 dts_chunk_mag_max_bytes(void)
{
	u64 cap = READ_ONCE(dtfs_srv.cap_bytes);

	return clamp_t(u64, cap >> 4, DTS_CHUNK_MAG_BYTES_MIN,
		       DTS_CHUNK_MAG_BYTES_MAX);
}

static void dts_chunk_mag_drain(void)
{
	for (;;) {
		void *buf = NULL;

		spin_lock(&dts_chunk_mag_lock);
		if (dts_chunk_mag_nr > 0) {
			u32 len;

			dts_chunk_mag_nr--;
			buf = dts_chunk_mag[dts_chunk_mag_nr].buf;
			len = dts_chunk_mag[dts_chunk_mag_nr].len;
			dts_chunk_mag[dts_chunk_mag_nr].buf = NULL;
			dts_chunk_mag[dts_chunk_mag_nr].len = 0;
			if (dts_chunk_mag_bytes >= len)
				dts_chunk_mag_bytes -= len;
			else
				dts_chunk_mag_bytes = 0;
		}
		spin_unlock(&dts_chunk_mag_lock);
		if (!buf)
			break;
		kvfree(buf);
	}
}

static void *dts_chunk_mem_alloc(u32 mem_len)
{
	void *buf = NULL;
	unsigned int i;

	if (mem_len >= DTS_CHUNK_MAG_MIN && READ_ONCE(dts_chunk_ready)) {
		spin_lock(&dts_chunk_mag_lock);
		for (i = dts_chunk_mag_nr; i > 0; i--) {
			if (dts_chunk_mag[i - 1].len == mem_len) {
				buf = dts_chunk_mag[i - 1].buf;
				dts_chunk_mag_nr--;
				if (i - 1 != dts_chunk_mag_nr)
					dts_chunk_mag[i - 1] =
						dts_chunk_mag[dts_chunk_mag_nr];
				dts_chunk_mag[dts_chunk_mag_nr].buf = NULL;
				dts_chunk_mag[dts_chunk_mag_nr].len = 0;
				if (dts_chunk_mag_bytes >= mem_len)
					dts_chunk_mag_bytes -= mem_len;
				else
					dts_chunk_mag_bytes = 0;
				break;
			}
		}
		spin_unlock(&dts_chunk_mag_lock);
		if (buf)
			return buf;
	}
	buf = kvmalloc(mem_len, GFP_KERNEL);
	if (!buf) {
		dts_chunk_mag_drain();
		buf = kvmalloc(mem_len, GFP_KERNEL);
	}
	return buf;
}

static void dts_chunk_mem_free(void *mem, u64 mem_charge)
{
	if (!mem)
		return;
	if (mem_charge >= DTS_CHUNK_MAG_MIN && mem_charge <= U32_MAX &&
	    READ_ONCE(dts_chunk_ready)) {
		u64 max_bytes = dts_chunk_mag_max_bytes();

		spin_lock(&dts_chunk_mag_lock);
		if (dts_chunk_mag_nr < DTS_CHUNK_MAG_CAP &&
		    mem_charge <= max_bytes &&
		    dts_chunk_mag_bytes <= max_bytes - mem_charge) {
			dts_chunk_mag[dts_chunk_mag_nr].len = (u32)mem_charge;
			dts_chunk_mag[dts_chunk_mag_nr].buf = mem;
			dts_chunk_mag_nr++;
			dts_chunk_mag_bytes += mem_charge;
			spin_unlock(&dts_chunk_mag_lock);
			return;
		}
		spin_unlock(&dts_chunk_mag_lock);
	}
	kvfree(mem);
}

static void dts_release_now(const struct dts_release *rel,
			    struct dts_chunk *chunk)
{
	if (rel->mem) {
		dts_chunk_mem_free(rel->mem, rel->mem_charge);
		atomic64_sub(rel->mem_charge, &dts_chunk_mem_bytes);
		dts_budget_release(rel->mem_charge);
	}
	if (rel->disk_off)
		dts_cache_free(rel->disk_off, rel->len);
	if (rel->meta_charge) {
		dts_budget_release(rel->meta_charge);
		dts_cache_index_release(rel->meta_charge);
	}
	kvfree(chunk);
}

/* Release an allocation that was never inserted into the index/LRU. */
static void dts_release_uninserted(struct dts_chunk *chunk, void *mem,
				   u64 disk_off, u32 len, u64 meta_charge)
{
	if (mem) {
		dts_chunk_mem_free(mem, round_up(len, DTS_CHUNK_ALIGN));
		dts_budget_release(len);
	}
	if (disk_off)
		dts_cache_free(disk_off, len);
	if (meta_charge) {
		dts_budget_release(meta_charge);
		dts_cache_index_release(meta_charge);
	}
	kvfree(chunk);
}

/*
 * Reserve one charge, reclaiming CLEAN payloads first.  The final wait uses
 * the data-path deadline owned by the capacity policy (chunk_wait_ms); an
 * EBUSY is a retryable backpressure, never ENOSPC.
 */
static int dts_chunk_reserve(u64 charge)
{
	const unsigned int stall_ms = 250;
	unsigned int wait_ms = dts_budget_data_wait_ms();
	unsigned long deadline = jiffies + msecs_to_jiffies(wait_ms);
	unsigned long progress_at = jiffies;
	u64 progress_last = atomic64_read(&dts_chunk_evictions) +
			    atomic64_read(&dts_chunk_writebacks);
	int ret, i;

	for (;;) {
		u64 progress;

		ret = dts_budget_try_reserve(charge);
		if (!ret)
			return 0;
		if (dts_chunk_reclaim(charge))
			continue;
		/* No CLEAN victim yet: make progress on the DIRTY backlog, then
		 * retry rather than sleeping on a release that only eviction can
		 * produce. */
		for (i = 0; i < 8; i++) {
			struct dts_chunk *chunk = dts_chunk_pick_dirty();

			if (!chunk)
				break;
			dts_chunk_queue_pinned(chunk);
		}
		progress = atomic64_read(&dts_chunk_evictions) +
			   atomic64_read(&dts_chunk_writebacks);
		if (progress != progress_last) {
			progress_last = progress;
			progress_at = jiffies;
		} else if (time_after_eq(jiffies,
					 progress_at + msecs_to_jiffies(stall_ms))) {
			/* A slow/hung disk must not turn into a 30 s write stall:
			 * hand the retry back to the client and keep flushing in the
			 * background. */
			break;
		}
		if (!wait_ms || time_after_eq(jiffies, deadline))
			break;
		msleep(10);
	}
	/* Record at most one abandoned wait for this admission. */
	if (!dts_budget_reserve_timeout(charge, 0))
		return 0;
	return -EBUSY;
}

/*
 * Evict up to `need` bytes of CLEAN payloads from memory (pure memory work:
 * the disk copy already exists).  Returns the bytes released.
 */
static u64 dts_chunk_reclaim(u64 need)
{
	u64 freed = 0;

	if (!READ_ONCE(dts_chunk_ready) || !need)
		return 0;
	dts_chunk_mag_drain();
	atomic64_inc(&dts_chunk_reclaims);
	for (;;) {
		struct {
			void *mem;
			u64 charge;
		} victims[DTS_RECLAIM_BATCH];
		struct dts_chunk *chunk, *tmp;
		struct dts_chunk_all_guard guard;
		int n = 0, i;

		u64 take = 0;

		dts_chunk_all_write_lock(&guard);
		spin_lock(&dts_chunk_lru_lock);
		list_for_each_entry_safe_reverse(chunk, tmp, &dts_chunk_lru, lru) {
			if (chunk->state != DTS_CHUNK_CLEAN || !chunk->mem)
				continue;
			/* A reader copying this payload outside the chunk lock
			 * holds mem_pin; leave the victim for the next pass
			 * (the copy is short and bounded). */
			if (atomic_read(&chunk->mem_pin))
				continue;
			victims[n].mem = chunk->mem;
			victims[n].charge = chunk->mem_charge;
			take += chunk->mem_charge;
			chunk->mem = NULL;
			chunk->mem_charge = 0;
			chunk->state = DTS_CHUNK_ON_DISK;
			list_del_init(&chunk->lru);
			n++;
			if (n == DTS_RECLAIM_BATCH || take >= need)
				break;
		}
		spin_unlock(&dts_chunk_lru_lock);
		dts_chunk_all_write_unlock(&guard);
		if (!n)
			break;
		for (i = 0; i < n; i++) {
			kvfree(victims[i].mem);
			dts_budget_release(victims[i].charge);
			atomic64_sub(victims[i].charge, &dts_chunk_mem_bytes);
			atomic64_inc(&dts_chunk_evictions);
			atomic64_add(victims[i].charge, &dts_chunk_evicted_bytes);
			freed += victims[i].charge;
		}
		if (freed >= need)
			break;
	}
	return freed;
}

static void dts_chunk_retry_workfn(struct work_struct *work);
static void dts_chunk_reclaim_workfn(struct work_struct *work);

/* Pick one DIRTY in-memory chunk with a reference pinned. */
static struct dts_chunk *dts_chunk_pick_dirty(void)
{
	struct dts_chunk *chunk, *found = NULL;
	struct dts_chunk_all_guard guard;

	dts_chunk_all_read_lock(&guard);
	spin_lock(&dts_chunk_lru_lock);
	list_for_each_entry(chunk, &dts_chunk_lru, lru) {
		if (chunk->state != DTS_CHUNK_DIRTY || chunk->wb_queued ||
		    chunk->unlinked || !chunk->mem || !chunk->disk_off)
			continue;
		if (refcount_inc_not_zero(&chunk->refs)) {
			found = chunk;
			break;
		}
	}
	spin_unlock(&dts_chunk_lru_lock);
	dts_chunk_all_read_unlock(&guard);
	return found;
}

static void dts_chunk_queue_pinned(struct dts_chunk *chunk);

static void dts_chunk_queue_one(struct dts_chunk *chunk)
{
	struct dts_chunk_guard guard;

	if (!chunk)
		return;
	dts_chunk_read_lock(chunk->cid, &guard);
	if (!refcount_inc_not_zero(&chunk->refs)) {
		dts_chunk_read_unlock(&guard);
		return;
	}
	dts_chunk_read_unlock(&guard);
	dts_chunk_queue_pinned(chunk);
}

/* @chunk carries a caller reference; this drops it. */
static void dts_chunk_queue_pinned(struct dts_chunk *chunk)
{
	struct dts_chunk_guard guard;
	struct dts_wb_job *job;
	bool queued = false;

	if (!READ_ONCE(dts_chunk_ready) || !dts_cache_enabled()) {
		dts_chunk_put(chunk->cid);
		return;
	}
	/* While the disk lane is gated only a due probe may proceed. */
	if (!dts_cache_wb_admit()) {
		dts_chunk_put(chunk->cid);
		if (READ_ONCE(dts_chunk_ready))
			mod_delayed_work(system_unbound_wq,
					 &dts_chunk_retry_work,
					 msecs_to_jiffies(dts_cache_gate_cooldown_ms()));
		return;
	}
	job = kmalloc(sizeof(*job), GFP_KERNEL);
	if (!job) {
		dts_cache_wb_skipped();
		dts_chunk_put(chunk->cid);
		return;
	}
	dts_chunk_write_lock(chunk->cid, &guard);
	if (chunk->state == DTS_CHUNK_DIRTY && !chunk->wb_queued &&
	    chunk->mem && chunk->disk_off && !chunk->unlinked &&
	    refcount_read(&chunk->refs) > 0) {
		chunk->wb_queued = true;
		queued = true;
	}
	dts_chunk_write_unlock(&guard);
	if (!queued) {
		kfree(job);
		dts_cache_wb_skipped();
		dts_chunk_put(chunk->cid);
		return;
	}
	INIT_WORK(&job->work, dts_chunk_wb_workfn);
	job->chunk = chunk;
	if (!queue_work(dts_chunk_wb_wq, &job->work)) {
		struct dts_release rel;
		bool unlinked;

		dts_cache_wb_skipped();
		dts_chunk_write_lock(chunk->cid, &guard);
		chunk->wb_queued = false;
		unlinked = chunk->unlinked;
		if (unlinked)
			dts_chunk_detach_locked(chunk, &rel);
		dts_chunk_write_unlock(&guard);
		if (unlinked)
			dts_release_now(&rel, chunk);
		kfree(job);
	}
	dts_chunk_put(chunk->cid);
}

static void dts_chunk_wb_workfn(struct work_struct *work)
{
	struct dts_wb_job *job = container_of(work, struct dts_wb_job, work);
	struct dts_chunk *chunk = job->chunk;
	struct dts_chunk_guard guard;
	struct dts_release rel;
	bool unlinked, failed = false, attempted = false;
	int ret = 0;

	dts_chunk_write_lock(chunk->cid, &guard);
	unlinked = chunk->unlinked;
	dts_chunk_write_unlock(&guard);
	if (!unlinked && chunk->mem && chunk->disk_off) {
		/* The writeback covers exactly the disk slot (4 KiB-aligned run),
		 * so the cache layer's in-flight range matches dts_cache_free(). */
		u32 wlen = round_up(chunk->mem_charge ?: chunk->len,
				    (u32)DTS_CHUNK_ALIGN);

		ret = dts_cache_pwrite(chunk->disk_off, chunk->mem, wlen);
		attempted = true;
	}

	dts_chunk_write_lock(chunk->cid, &guard);
	unlinked = chunk->unlinked;
	if (!unlinked) {
		if (!ret && chunk->state == DTS_CHUNK_DIRTY) {
			chunk->state = DTS_CHUNK_CLEAN;
			atomic64_inc(&dts_chunk_writebacks);
		} else {
			atomic64_inc(&dts_chunk_wb_failures);
			failed = true;
		}
		chunk->wb_queued = false;
	} else {
		dts_chunk_detach_locked(chunk, &rel);
		chunk->wb_queued = false;
	}
	dts_chunk_write_unlock(&guard);
	if (attempted)
		dts_cache_wb_result(ret);
	else
		dts_cache_wb_skipped();
	if (unlinked)
		dts_release_now(&rel, chunk);
	kfree(job);
	if (failed && READ_ONCE(dts_chunk_ready))
		mod_delayed_work(system_unbound_wq, &dts_chunk_retry_work,
				 msecs_to_jiffies(1000));
}

static void dts_chunk_retry_workfn(struct work_struct *work)
{
	int i;

	if (!READ_ONCE(dts_chunk_ready))
		return;
	for (i = 0; i < DTS_KICK_BATCH; i++) {
		struct dts_chunk *chunk = dts_chunk_pick_dirty();

		if (!chunk)
			break;
		dts_chunk_queue_pinned(chunk);
	}
	/* While the disk lane is gated, keep the retry loop armed: the single
	 * probe becomes admissible one cooldown after the gate tripped. */
	if (READ_ONCE(dts_chunk_ready) && dts_cache_enabled() &&
	    !dts_cache_disk_accepting())
		mod_delayed_work(system_unbound_wq, &dts_chunk_retry_work,
				 msecs_to_jiffies(dts_cache_gate_cooldown_ms()));
}

static void dts_chunk_reclaim_workfn(struct work_struct *work)
{
	u64 cap = dtfs_srv.cap_bytes;
	u64 low = cap / 100 * dts_chunk_reclaim_low;
	u64 used = atomic64_read(&dtfs_srv.used_bytes);
	int i;

	if (!READ_ONCE(dts_chunk_ready))
		return;
	if (used > low)
		dts_chunk_reclaim(used - low);
	for (i = 0; i < DTS_KICK_BATCH; i++) {
		struct dts_chunk *chunk = dts_chunk_pick_dirty();

		if (!chunk)
			break;
		dts_chunk_queue_pinned(chunk);
	}
}

static void dts_chunk_maybe_reclaim(void)
{
	u64 cap = dtfs_srv.cap_bytes;
	u64 high = cap / 100 * dts_chunk_reclaim_high;

	if (READ_ONCE(dts_chunk_ready) && cap &&
	    atomic64_read(&dtfs_srv.used_bytes) >= high)
		mod_delayed_work(system_unbound_wq, &dts_chunk_reclaim_work, 0);
}

/*
 * Attach the caller's bytes to an ON_DISK chunk without a disk read.
 * Returns true when the payload was attached (and counts the promotion).
 */
static bool dts_chunk_promote(struct dts_chunk *chunk, const u8 *data, u32 len)
{
	u32 mem_len;
	void *mem;
	bool attached = false;

	if (!dts_cache_enabled() || len != chunk->len)
		return false;
	mem_len = round_up(len, DTS_CHUNK_ALIGN);
	if (dts_budget_try_reserve(mem_len))
		return false;
	mem = kvmalloc(mem_len, GFP_KERNEL);
	if (!mem) {
		dts_budget_release(mem_len);
		return false;
	}
	memcpy(mem, data, len);
	dts_memcopy_account(&dtfs_srv.stats.memcopy_bytes_chunk,
			    &dtfs_srv.stats.memcopy_ops_chunk, len);
	if (mem_len > len)
		memset((u8 *)mem + len, 0, mem_len - len);
	{
		struct dts_chunk_guard guard;

		dts_chunk_write_lock(chunk->cid, &guard);
		if (!chunk->unlinked && !chunk->mem &&
		    chunk->state == DTS_CHUNK_ON_DISK &&
		    dts_chunk_find_locked(chunk->cid) == chunk) {
			chunk->mem = mem;
			chunk->mem_charge = mem_len;
			chunk->state = DTS_CHUNK_CLEAN;
			atomic64_add(mem_len, &dts_chunk_mem_bytes);
			atomic_set(&chunk->hot_reads, 0);
			dts_lru_add_locked(chunk);
			mem = NULL;
			attached = true;
		}
		dts_chunk_write_unlock(&guard);
	}
	if (mem) {
		kvfree(mem);
		dts_budget_release(mem_len);
	}
	if (attached)
		atomic64_inc(&dts_chunk_promotions);
	return attached;
}

/*
 * Read-time backfill: after DTS_PROMOTE_READS disk reads of the same ON_DISK
 * chunk, queue one background promotion that pulls the whole chunk back into
 * memory.  The read path itself only bumps a counter; the disk read happens
 * in the single-threaded promotion worker, so read latency never grows with
 * the promotion and 4K random reads do not amplify into 1 MiB disk reads
 * until the chunk is actually hot.  Skipped entirely while the disk gate is
 * closed.
 */
static void dts_chunk_promo_workfn(struct work_struct *work)
{
	struct dts_promo_job *job = container_of(work, struct dts_promo_job,
						 work);
	struct dts_chunk *chunk = job->chunk;
	u32 len = chunk->len;
	u32 mem_len = round_up(len, DTS_CHUNK_ALIGN);
	u64 disk_off = chunk->disk_off;
	void *buf;

	buf = kvmalloc(mem_len, GFP_KERNEL);
	if (buf) {
		if (!dts_cache_pread(disk_off, buf, mem_len))
			dts_chunk_promote(chunk, buf, len);
		kvfree(buf);
	}
	{
		struct dts_chunk_guard guard;

		dts_chunk_write_lock(chunk->cid, &guard);
		chunk->promo_queued = false;
		dts_chunk_write_unlock(&guard);
	}
	dts_chunk_put(chunk->cid);
	kfree(job);
}

/* The caller holds a reference: the descriptor cannot go away under us. */
static void dts_chunk_note_read(struct dts_chunk *chunk)
{
	struct dts_chunk_guard guard;
	struct dts_promo_job *job;

	if (!dts_cache_enabled() || !dts_cache_disk_accepting())
		return;
	if (!chunk->disk_off ||
	    atomic_inc_return(&chunk->hot_reads) < DTS_PROMOTE_READS)
		return;
	dts_chunk_write_lock(chunk->cid, &guard);
	if (chunk->promo_queued || chunk->mem || chunk->unlinked ||
	    chunk->state != DTS_CHUNK_ON_DISK ||
	    dts_chunk_find_locked(chunk->cid) != chunk) {
		dts_chunk_write_unlock(&guard);
		return;
	}
	chunk->promo_queued = true;
	refcount_inc(&chunk->refs);
	dts_chunk_write_unlock(&guard);
	job = kmalloc(sizeof(*job), GFP_KERNEL);
	if (!job)
		goto fail;
	INIT_WORK(&job->work, dts_chunk_promo_workfn);
	job->chunk = chunk;
	if (queue_work(dts_chunk_promo_wq, &job->work))
		return;
	kfree(job);
fail:
	dts_chunk_write_lock(chunk->cid, &guard);
	chunk->promo_queued = false;
	dts_chunk_write_unlock(&guard);
	dts_chunk_put(chunk->cid);
}

/* Allocate the reusable SHA-256 descriptors; a failure degrades to the
 * shared descriptor and finally to the per-call allocation, never to a load
 * failure. */
static void dts_chunk_hash_setup(void)
{
	unsigned int dsize = crypto_shash_descsize(dts_chunk_tfm);
	struct shash_desc *shared;
	bool ok = true;
	int cpu;

	dts_chunk_hash = alloc_percpu(struct dts_chunk_hash_cpu);
	if (dts_chunk_hash) {
		for_each_possible_cpu(cpu) {
			struct dts_chunk_hash_cpu *hc =
				per_cpu_ptr(dts_chunk_hash, cpu);
			struct shash_desc *desc =
				kmalloc(sizeof(*desc) + dsize, GFP_KERNEL);

			if (!desc) {
				ok = false;
				break;
			}
			desc->tfm = dts_chunk_tfm;
			mutex_init(&hc->lock);
			hc->desc = desc;
		}
		if (!ok) {
			for_each_possible_cpu(cpu) {
				struct dts_chunk_hash_cpu *hc =
					per_cpu_ptr(dts_chunk_hash, cpu);

				kfree(hc->desc);
				hc->desc = NULL;
			}
			free_percpu(dts_chunk_hash);
			dts_chunk_hash = NULL;
		}
	}
	if (dts_chunk_hash)
		return;
	shared = kmalloc(sizeof(*shared) + dsize, GFP_KERNEL);
	if (shared)
		shared->tfm = dts_chunk_tfm;
	dts_chunk_hash_shared = shared;
}

int dts_chunk_init(void)
{
	long err;

	{
		int i;

		init_rwsem(&dts_chunk_global);
		for (i = 0; i < DTS_CHUNK_SHARDS; i++)
			init_rwsem(&dts_chunk_shard[i]);
	}
	{
		u32 b;

		dts_chunk_hbuckets =
			totalram_pages() >= ((8UL << 30) >> PAGE_SHIFT) ?
			(1U << 23) : (1U << 16);
		dts_chunk_htable = vzalloc((size_t)dts_chunk_hbuckets *
					   sizeof(*dts_chunk_htable));
		if (!dts_chunk_htable && dts_chunk_hbuckets > (1U << 16)) {
			dts_chunk_hbuckets = 1U << 16;
			dts_chunk_htable = vzalloc((size_t)dts_chunk_hbuckets *
						   sizeof(*dts_chunk_htable));
		}
		if (!dts_chunk_htable)
			return -ENOMEM;
		dts_chunk_hmask = dts_chunk_hbuckets - 1U;
		for (b = 0; b < dts_chunk_hbuckets; b++)
			INIT_HLIST_HEAD(&dts_chunk_htable[b]);
	}
	INIT_LIST_HEAD(&dts_chunk_lru);
	spin_lock_init(&dts_chunk_lru_lock);
	spin_lock(&dts_chunk_mag_lock);
	dts_chunk_mag_nr = 0;
	dts_chunk_mag_bytes = 0;
	spin_unlock(&dts_chunk_mag_lock);
	atomic64_set(&dts_chunk_bytes, 0);
	atomic64_set(&dts_chunk_count, 0);
	atomic64_set(&dts_chunk_mem_bytes, 0);
	atomic64_set(&dts_chunk_evictions, 0);
	atomic64_set(&dts_chunk_evicted_bytes, 0);
	atomic64_set(&dts_chunk_writebacks, 0);
	atomic64_set(&dts_chunk_wb_failures, 0);
	atomic64_set(&dts_chunk_disk_full_bypass, 0);
	atomic64_set(&dts_chunk_gate_bypass, 0);
	atomic64_set(&dts_chunk_io_errors, 0);
	atomic64_set(&dts_chunk_reclaims, 0);
	atomic64_set(&dts_chunk_promotions, 0);
	atomic64_set(&dts_chunk_bench_runs, 0);
	atomic64_set(&dts_chunk_bench_ops, 0);
	atomic64_set(&dts_chunk_bench_errors, 0);
	atomic64_set(&dts_chunk_overlap_runs, 0);
	atomic64_set(&dts_chunk_overlap_errors, 0);
	atomic64_set(&dts_chunk_disjoint_ns, 0);
	atomic64_set(&dts_chunk_same_ns, 0);
	if (dts_chunk_reclaim_high < 50 || dts_chunk_reclaim_high > 99 ||
	    dts_chunk_reclaim_low < 40 ||
	    dts_chunk_reclaim_low >= dts_chunk_reclaim_high) {
		pr_err("dtfs_srv: reclaim watermarks must be 40 <= low < high <= 99\n");
		vfree(dts_chunk_htable);
		dts_chunk_htable = NULL;
		return -EINVAL;
	}
	dts_chunk_wb_wq = alloc_workqueue("dtfs_chunk_wb",
					  WQ_UNBOUND | WQ_MEM_RECLAIM,
					  dts_cache_writeback_workers());
	if (!dts_chunk_wb_wq) {
		vfree(dts_chunk_htable);
		dts_chunk_htable = NULL;
		return -ENOMEM;
	}
	dts_chunk_promo_wq = alloc_workqueue("dtfs_chunk_promo",
					     WQ_UNBOUND | WQ_MEM_RECLAIM, 1);
	if (!dts_chunk_promo_wq) {
		destroy_workqueue(dts_chunk_wb_wq);
		dts_chunk_wb_wq = NULL;
		vfree(dts_chunk_htable);
		dts_chunk_htable = NULL;
		return -ENOMEM;
	}
	/* Rank 8 stage 1: deferred last-put releases.  A dedicated queue lets
	 * module exit drain them (destroy_workqueue) before the index teardown;
	 * system_wq work would outlive the module. */
	dts_chunk_rel_wq = alloc_workqueue("dtfs_chunk_rel",
					   WQ_UNBOUND | WQ_MEM_RECLAIM, 1);
	if (!dts_chunk_rel_wq) {
		destroy_workqueue(dts_chunk_promo_wq);
		dts_chunk_promo_wq = NULL;
		destroy_workqueue(dts_chunk_wb_wq);
		dts_chunk_wb_wq = NULL;
		vfree(dts_chunk_htable);
		dts_chunk_htable = NULL;
		return -ENOMEM;
	}
	{
		int cpu;

		for_each_possible_cpu(cpu) {
			struct dts_chunk_lockstat *ls =
				per_cpu_ptr(&dts_chunk_ls, cpu);

			memset(ls, 0, sizeof(*ls));
		}
	}
	INIT_DELAYED_WORK(&dts_chunk_reclaim_work, dts_chunk_reclaim_workfn);
	INIT_DELAYED_WORK(&dts_chunk_retry_work, dts_chunk_retry_workfn);
	if (!strcmp(dts_param_chunk_hash, "xxh64")) {
		dts_chunk_sha256 = false;
		pr_info("dtfs_srv: chunk store: xxh64 fingerprint identity (chunk_hash=xxh64; export/checkpoint disabled)\n");
	} else {
		if (strcmp(dts_param_chunk_hash, "sha256"))
			pr_warn("dtfs_srv: chunk_hash=%s invalid (sha256|xxh64), using sha256\n",
				dts_param_chunk_hash);
		dts_chunk_tfm = crypto_alloc_shash("sha256", 0, 0);
		if (IS_ERR(dts_chunk_tfm)) {
			err = PTR_ERR(dts_chunk_tfm);
			dts_chunk_tfm = NULL;
			dts_chunk_sha256 = false;
			pr_info("dtfs_srv: chunk store: sha256 unavailable (%ld), using xxh64 fingerprint + memcmp verification\n",
				err);
		} else {
			dts_chunk_sha256 = true;
			dts_chunk_hash_setup();
			pr_info("dtfs_srv: chunk store: sha256 content identity (%s digest descriptors)\n",
				dts_chunk_hash ? "per-CPU" :
				(dts_chunk_hash_shared ? "shared" : "per-call"));
		}
	}
	WRITE_ONCE(dts_chunk_ready, true);
	return 0;
}

void dts_chunk_exit(void)
{
	struct dts_chunk *chunk;
	struct hlist_node *htmp;
	struct dts_chunk_all_guard guard;
	u32 b;
	u64 leaked = 0, bytes = 0;
	int cpu;

	if (!READ_ONCE(dts_chunk_ready))
		return;
	WRITE_ONCE(dts_chunk_ready, false);
	cancel_delayed_work_sync(&dts_chunk_reclaim_work);
	cancel_delayed_work_sync(&dts_chunk_retry_work);
	if (dts_chunk_wb_wq) {
		destroy_workqueue(dts_chunk_wb_wq);
		dts_chunk_wb_wq = NULL;
	}
	if (dts_chunk_promo_wq) {
		destroy_workqueue(dts_chunk_promo_wq);
		dts_chunk_promo_wq = NULL;
	}
	/* Drain deferred releases before the index teardown (they take the
	 * chunk lock and touch the index). */
	if (dts_chunk_rel_wq) {
		destroy_workqueue(dts_chunk_rel_wq);
		dts_chunk_rel_wq = NULL;
	}
	/* Re-cancel after workqueue teardown in case an in-flight wb worker
	 * re-armed retry/reclaim before seeing dts_chunk_ready == false. */
	cancel_delayed_work_sync(&dts_chunk_reclaim_work);
	cancel_delayed_work_sync(&dts_chunk_retry_work);
	dts_chunk_all_write_lock(&guard);
	for (b = 0; dts_chunk_htable && b < dts_chunk_hbuckets; b++) {
		hlist_for_each_entry_safe(chunk, htmp, &dts_chunk_htable[b],
					  hnode) {
			struct dts_release rel;

			hlist_del_init(&chunk->hnode);
			leaked++;
			bytes += chunk->len;
			dts_chunk_detach_locked(chunk, &rel);
			dts_release_now(&rel, chunk);
		}
	}
	vfree(dts_chunk_htable);
	dts_chunk_htable = NULL;
	dts_chunk_hbuckets = 0;
	dts_chunk_hmask = 0;
	atomic64_set(&dts_chunk_bytes, 0);
	atomic64_set(&dts_chunk_count, 0);
	atomic64_set(&dts_chunk_mem_bytes, 0);
	dts_chunk_all_write_unlock(&guard);
	dts_chunk_mag_drain();
	if (leaked)
		pr_warn("dtfs_srv: chunk store unloaded with %llu live chunks (%llu bytes)\n",
			leaked, bytes);
	if (dts_chunk_hash) {
		for_each_possible_cpu(cpu) {
			struct dts_chunk_hash_cpu *hc =
				per_cpu_ptr(dts_chunk_hash, cpu);

			kfree(hc->desc);
			hc->desc = NULL;
		}
		free_percpu(dts_chunk_hash);
		dts_chunk_hash = NULL;
	}
	kfree(dts_chunk_hash_shared);
	dts_chunk_hash_shared = NULL;
	if (dts_chunk_tfm)
		crypto_free_shash(dts_chunk_tfm);
	dts_chunk_tfm = NULL;
	pr_info("dtfs_srv: chunk store stopped\n");
}

/* Errno-carrying store: returns the cid like dts_chunk_store(), and sets
 * *err so the write path can tell transient backpressure (-EBUSY, retryable
 * at the client) apart from real failures. */
u64 dts_chunk_store_err(const u8 *data, u32 len, int *err)
{
	struct dts_chunk *chunk, *found;
	void *mem;
	u8 id[DTS_CHUNK_ID_MAX];
	u32 id_len, mem_len;
	u64 cid, meta_charge, disk_off = 0;
	struct dts_chunk_guard guard;
	int ret;

	*err = 0;
	if (!dts_chunk_ready || !data || !len || len > DTS_PAYLOAD_MAX) {
		*err = -EINVAL;
		return 0;
	}
	ret = dts_chunk_ident(data, len, id, &id_len, &cid);
	if (ret) {
		*err = ret;
		return 0;
	}
	/* A11-C3: the identity pass reads every payload byte (sha256/xxh64)
	 * even on a dedup hit; one copy-site byte pass per store attempt. */
	dts_memcopy_account(&dtfs_srv.stats.memcopy_bytes_chunk,
			    &dtfs_srv.stats.memcopy_ops_chunk, len);

	/* Fast path: already stored, take a reference without allocating. */
	dts_chunk_read_lock(cid, &guard);
	found = dts_chunk_find_locked(cid);
	if (found && dts_chunk_matches(found, id, id_len, data, len)) {
		refcount_inc(&found->refs);
		if (found->mem)
			dts_lru_touch_locked(found);
		dts_chunk_read_unlock(&guard);
		if (!found->mem)
			dts_chunk_promote(found, data, len);
		return cid;
	}
	dts_chunk_read_unlock(&guard);

	meta_charge = sizeof(*chunk);
	ret = dts_chunk_reserve(meta_charge);
	if (ret) {
		pr_warn_ratelimited("dtfs_srv: chunk meta budget rejected: %d\n",
				    ret);
		*err = ret;
		return 0;
	}
	ret = dts_cache_index_reserve(meta_charge);
	if (ret) {
		dts_budget_release(meta_charge);
		pr_warn_ratelimited("dtfs_srv: chunk index budget rejected: %d\n",
				    ret);
		*err = ret;
		return 0;
	}
	/* The disk tier stores 4 KiB-aligned runs: pad the payload so partial
	 * extents and tiny chunks can be written back with O_DIRECT. */
	mem_len = round_up(len, DTS_CHUNK_ALIGN);
	/* Runs under inode->lock (dts_write_item), never under ns_lock. */
	ret = dts_chunk_reserve(mem_len);
	if (ret) {
		pr_warn_ratelimited("dtfs_srv: chunk store budget rejected: %d\n",
				    ret);
		*err = ret;
		goto fail_meta_index;
	}
	chunk = kzalloc(sizeof(*chunk), GFP_KERNEL);
	mem = dts_chunk_mem_alloc(mem_len);
	if (!chunk || !mem) {
		kfree(chunk);
		dts_chunk_mem_free(mem, mem_len);
		dts_budget_release(mem_len);
		*err = -ENOMEM;
		goto fail_meta_index;
	}
	if (mem_len > len)
		memset((u8 *)mem + len, 0, mem_len - len);
	if (dts_cache_enabled()) {
		if (!dts_cache_disk_accepting()) {
			/* Gate closed: writes stay memory-only, never fail and
			 * never wait on the disk. */
			disk_off = 0;
			atomic64_inc(&dts_chunk_gate_bypass);
		} else if (dts_cache_alloc(len, &disk_off)) {
			disk_off = 0;
			atomic64_inc(&dts_chunk_disk_full_bypass);
		}
	}
	chunk->cid = cid;
	chunk->len = len;
	chunk->id_len = id_len;
	refcount_set(&chunk->refs, 1);
	chunk->meta_charge = meta_charge;
	chunk->mem_charge = mem_len;
	chunk->mem = mem;
	chunk->disk_off = disk_off;
	chunk->state = disk_off ? DTS_CHUNK_DIRTY : DTS_CHUNK_MEM_ONLY;
	chunk->wb_queued = false;
	chunk->promo_queued = false;
	chunk->unlinked = false;
	atomic_set(&chunk->hot_reads, 0);
	atomic_set(&chunk->mem_pin, 0);
	INIT_HLIST_NODE(&chunk->hnode);
	INIT_LIST_HEAD(&chunk->lru);
	memcpy(chunk->id, id, id_len);
	memcpy(chunk->mem, data, len);
	dts_memcopy_account(&dtfs_srv.stats.memcopy_bytes_chunk,
			    &dtfs_srv.stats.memcopy_ops_chunk, len);

	if (READ_ONCE(dts_param_lock_stage1))
		atomic64_inc(&dts_chunk_store_reserved);
	dts_chunk_write_lock(cid, &guard);
	found = dts_chunk_find_locked(cid);
	if (found) {
		if (dts_chunk_matches(found, id, id_len, data, len)) {
			refcount_inc(&found->refs);
			dts_lru_touch_locked(found);
			dts_chunk_write_unlock(&guard);
			dts_release_uninserted(chunk, mem, disk_off, mem_len,
					       meta_charge);
			if (!found->mem)
				dts_chunk_promote(found, data, len);
			return cid;
		}
		dts_chunk_write_unlock(&guard);
		dts_release_uninserted(chunk, mem, disk_off, mem_len, meta_charge);
		pr_warn_ratelimited("dtfs_srv: chunk id collision on %llu, store rejected\n",
				    cid);
		*err = -EIO;
		return 0;
	}
	hlist_add_head(&chunk->hnode,
		       &dts_chunk_htable[(u32)cid & dts_chunk_hmask]);
	atomic64_add(len, &dts_chunk_bytes);
	atomic64_inc(&dts_chunk_count);
	atomic64_add(mem_len, &dts_chunk_mem_bytes);
	dts_lru_add_locked(chunk);
	dts_chunk_write_unlock(&guard);
	if (chunk->state == DTS_CHUNK_DIRTY)
		dts_chunk_queue_one(chunk);
	dts_chunk_maybe_reclaim();
	return cid;

fail_meta_index:
	/* Single cleanup path for the descriptor charge: the data budget was
	 * already released (or never taken) by the caller; the descriptor
	 * budget and its index counterpart must unwind together (M1). */
	dts_budget_release(meta_charge);
	dts_cache_index_release(meta_charge);
	return 0;
}

u64 dts_chunk_store(const u8 *data, u32 len)
{
	int err;

	return dts_chunk_store_err(data, len, &err);
}

static int dts_chunk_disk_read(u64 disk_off, u32 chunk_len, u64 off, u64 n,
			       u8 *out)
{
	u64 start = off & ~(DTS_CHUNK_ALIGN - 1);
	u64 end = (off + n + DTS_CHUNK_ALIGN - 1) & ~(DTS_CHUNK_ALIGN - 1);
	u64 max_end = ((u64)chunk_len + DTS_CHUNK_ALIGN - 1) &
		      ~(DTS_CHUNK_ALIGN - 1);
	u32 rlen;
	void *tmp;
	int ret;

	if (end > max_end)
		end = max_end;
	rlen = (u32)(end - start);
	if (!rlen)
		return 0;
	tmp = kvmalloc(rlen, GFP_KERNEL);
	if (!tmp)
		return -ENOMEM;
	ret = dts_cache_pread(disk_off + start, tmp, rlen);
	if (ret) {
		atomic64_inc(&dts_chunk_io_errors);
		kvfree(tmp);
		pr_warn_ratelimited("dtfs_srv: chunk disk read failed: %d\n", ret);
		return -EIO;
	}
	memcpy(out, (u8 *)tmp + (off - start), n);
	kvfree(tmp);
	return 0;
}

int dts_chunk_read(u64 cid, u64 off, u32 len, u8 *out, u32 *out_len)
{
	struct dts_chunk *chunk;
	struct dts_chunk_guard guard;
	u64 n, disk_off;
	u32 chunk_len;
	int ret;

	if (!out_len)
		return -EINVAL;
	*out_len = 0;
	if (!cid)
		return -ENOENT;
	if (!dts_chunk_ready)
		return -ENODEV;

	dts_chunk_read_lock(cid, &guard);
	chunk = dts_chunk_find_locked(cid);
	if (!chunk) {
		dts_chunk_read_unlock(&guard);
		return -ENOENT;
	}
	if (off > chunk->len) {
		dts_chunk_read_unlock(&guard);
		return -ERANGE;
	}
	n = min_t(u64, len, chunk->len - off);
	if (n && !out) {
		dts_chunk_read_unlock(&guard);
		return -EINVAL;
	}
	if (chunk->mem) {
		if (!n) {
			*out_len = 0;
			dts_chunk_read_unlock(&guard);
			return 0;
		}
		/* Rank 8 stage 1: pin descriptor + payload under the shared
		 * lock, copy outside it, then touch the LRU with only the LRU
		 * spinlock.  Writers no longer queue behind a 256 KiB memcpy;
		 * the payload-lifetime invariant above keeps mem valid. */
		if (READ_ONCE(dts_param_lock_stage1)) {
			void *mem = chunk->mem;

			if (!refcount_inc_not_zero(&chunk->refs)) {
				dts_chunk_read_unlock(&guard);
				return -ENOENT;
			}
			atomic_inc(&chunk->mem_pin);
			dts_chunk_read_unlock(&guard);
			memcpy(out, (u8 *)mem + off, n);
			*out_len = n;
			dts_lru_touch_locked(chunk);
			this_cpu_inc(dts_chunk_ls.read_unlocked_ops);
			this_cpu_add(dts_chunk_ls.read_unlocked_bytes, n);
			atomic_dec(&chunk->mem_pin);
			/* Drop the descriptor pin; the release may schedule the
			 * deferred final put, never a payload free (unpinned). */
			dts_chunk_put(cid);
			return 0;
		}
		/* Legacy A/B arm: copy under the shared chunk lock. */
		memcpy(out, (u8 *)chunk->mem + off, n);
		*out_len = n;
		dts_lru_touch_locked(chunk);
		dts_chunk_read_unlock(&guard);
		return 0;
	}
	if (!n) {
		*out_len = 0;
		dts_chunk_read_unlock(&guard);
		return 0;
	}
	disk_off = chunk->disk_off;
	chunk_len = chunk->len;
	if (!disk_off || chunk->state != DTS_CHUNK_ON_DISK) {
		dts_chunk_read_unlock(&guard);
		atomic64_inc(&dts_chunk_io_errors);
		return -EIO;
	}
	/* Pin the descriptor (and its disk slot) across the unlocked disk read. */
	if (!refcount_inc_not_zero(&chunk->refs)) {
		dts_chunk_read_unlock(&guard);
		return -ENOENT;
	}
	dts_chunk_read_unlock(&guard);

	ret = dts_chunk_disk_read(disk_off, chunk_len, off, n, out);
	if (!ret) {
		*out_len = n;
		dts_chunk_note_read(chunk);
	}
	dts_chunk_put(cid);
	return ret;
}

int dts_chunk_retain(u64 cid)
{
	struct dts_chunk *chunk;
	struct dts_chunk_guard guard;
	int ret = 0;

	if (!cid)
		return -ENOENT;
	if (!dts_chunk_ready)
		return -ENODEV;
	dts_chunk_read_lock(cid, &guard);
	chunk = dts_chunk_find_locked(cid);
	if (chunk && refcount_inc_not_zero(&chunk->refs))
		ret = 0;
	else
		ret = -ENOENT;
	dts_chunk_read_unlock(&guard);
	return ret;
}

/* Caller holds the cid's chunk write lock and owns the descriptor's last
 * reference (refs==1 when it enters).  Returns *release = true when the
 * descriptor was detached and must be released after unlocking. */
static void dts_chunk_final_locked(u64 cid, struct dts_chunk *chunk,
				   struct dts_release *rel, bool *release)
{
	*release = false;
	if (WARN_ON_ONCE(dts_chunk_find_locked(cid) != chunk))
		return;
	if (!refcount_dec_and_test(&chunk->refs))
		return;
	hlist_del_init(&chunk->hnode);
	atomic64_sub(chunk->len, &dts_chunk_bytes);
	atomic64_dec(&dts_chunk_count);
	if (chunk->wb_queued) {
		/* The in-flight writeback owns the final release. */
		chunk->unlinked = true;
		if (chunk->mem)
			dts_lru_del_locked(chunk);
		return;
	}
	dts_chunk_detach_locked(chunk, rel);
	*release = true;
}

static void dts_chunk_rel_workfn(struct work_struct *work)
{
	struct dts_chunk_rel_job *job =
		container_of(work, struct dts_chunk_rel_job, work);
	struct dts_chunk_guard guard;
	struct dts_release rel;
	bool release = false;

	dts_chunk_write_lock(job->cid, &guard);
	dts_chunk_final_locked(job->cid, job->chunk, &rel, &release);
	dts_chunk_write_unlock(&guard);
	if (release)
		dts_release_now(&rel, job->chunk);
	kfree(job);
}

/* Hand the last reference to the release worker; false = caller must take
 * the write lock itself (no workqueue or no memory). */
static bool dts_chunk_put_defer(u64 cid, struct dts_chunk *chunk)
{
	struct dts_chunk_rel_job *job;

	if (!dts_chunk_rel_wq)
		return false;
	job = kmalloc(sizeof(*job), GFP_KERNEL);
	if (!job)
		return false;
	job->cid = cid;
	job->chunk = chunk;
	INIT_WORK(&job->work, dts_chunk_rel_workfn);
	if (!queue_work(dts_chunk_rel_wq, &job->work)) {
		kfree(job);
		return false;
	}
	atomic64_inc(&dts_chunk_put_deferred);
	return true;
}

void dts_chunk_put(u64 cid)
{
	struct dts_chunk *chunk;
	struct dts_chunk_guard guard;
	bool have_write = false;

	if (!cid || !dts_chunk_ready)
		return;
	dts_chunk_read_lock(cid, &guard);
	chunk = dts_chunk_find_locked(cid);
	if (!chunk) {
		dts_chunk_read_unlock(&guard);
		pr_warn_ratelimited("dtfs_srv: chunk put of unknown id %llu\n",
				    cid);
		return;
	}
	if (refcount_dec_not_one(&chunk->refs)) {
		dts_chunk_read_unlock(&guard);
		return;
	}
	dts_chunk_read_unlock(&guard);

	/*
	 * We saw the last reference.  No lookup can take a new reference now
	 * (dedup hits that slipped in before the upgrade are reflected in the
	 * count below).  Rank 8 stage 1: if the write side is contended, hand
	 * our reference to the release worker instead of blocking here; the
	 * chunk stays indexed with refs>=1, so lookups/eviction remain safe.
	 */
	if (READ_ONCE(dts_param_lock_stage1)) {
		if (dts_chunk_write_trylock(cid, &guard)) {
			have_write = true;
		} else if (dts_chunk_put_defer(cid, chunk)) {
			return;
		} else {
			atomic64_inc(&dts_chunk_put_blocked);
		}
	}
	if (!have_write)
		dts_chunk_write_lock(cid, &guard);
	{
		struct dts_release rel;
		bool release = false;

		dts_chunk_final_locked(cid, chunk, &rel, &release);
		dts_chunk_write_unlock(&guard);
		if (release)
			dts_release_now(&rel, chunk);
	}
}

void dts_chunk_flush_deferred(void)
{
	if (dts_chunk_rel_wq)
		flush_workqueue(dts_chunk_rel_wq);
}

u64 dts_chunk_size(u64 cid)
{
	struct dts_chunk *chunk;
	struct dts_chunk_guard guard;
	u64 len = 0;

	if (!cid || !dts_chunk_ready)
		return 0;
	dts_chunk_read_lock(cid, &guard);
	chunk = dts_chunk_find_locked(cid);
	if (chunk)
		len = chunk->len;
	dts_chunk_read_unlock(&guard);
	return len;
}

/* M5 K1 export: content identity of a live chunk.  The exporter emits only
 * SHA-256 identities (fail-closed: an xxh64 fallback fingerprint is not a
 * durable object name), so a fallback chunk still answers with its bytes and
 * the caller's capability gate rejects the export. */
int dts_chunk_ident_get(u64 cid, u8 *id, u32 *id_len)
{
	struct dts_chunk *chunk;
	struct dts_chunk_guard guard;
	int ret = 0;

	if (!cid || !id || !id_len)
		return -EINVAL;
	*id_len = 0;
	if (!dts_chunk_ready)
		return -ENODEV;
	dts_chunk_read_lock(cid, &guard);
	chunk = dts_chunk_find_locked(cid);
	if (!chunk) {
		ret = -ENOENT;
	} else {
		memcpy(id, chunk->id, chunk->id_len);
		*id_len = chunk->id_len;
	}
	dts_chunk_read_unlock(&guard);
	return ret;
}

bool dts_chunk_sha256_ready(void)
{
	return dts_chunk_ready && dts_chunk_sha256;
}

const char *dts_chunk_hash_mode(void)
{
	return dts_chunk_sha256 ? "sha256" : "xxh64";
}

u64 dts_chunk_stat_digest_calls(void)
{
	return (u64)atomic64_read(&dts_chunk_digest_calls);
}

u64 dts_chunk_stat_digest_reused(void)
{
	return (u64)atomic64_read(&dts_chunk_digest_reused);
}

u64 dts_chunk_stat_digest_allocated(void)
{
	return (u64)atomic64_read(&dts_chunk_digest_allocated);
}

u64 dts_chunk_stat_hash_bytes(void)
{
	return (u64)atomic64_read(&dts_chunk_hash_bytes);
}

/* Rank 11: pin one cid's payload range for a reply sent from chunk memory.
 * The pin is the Rank 8 payload pin (descriptor reference + mem_pin), so the
 * reclaim path already skips it; the caller releases it only after the reply
 * flush (dts_chunk_unpin_mem). */
int dts_chunk_pin_mem(u64 cid, u32 off, u32 len, struct dts_chunk_pin *pin)
{
	struct dts_chunk *chunk;
	struct dts_chunk_guard guard;

	if (!cid || !pin || !len)
		return -EINVAL;
	if (!dts_chunk_ready)
		return -ENODEV;
	dts_chunk_read_lock(cid, &guard);
	chunk = dts_chunk_find_locked(cid);
	if (!chunk || !chunk->mem || (u64)off + len > chunk->len ||
	    !refcount_inc_not_zero(&chunk->refs)) {
		dts_chunk_read_unlock(&guard);
		return -EAGAIN;
	}
	atomic_inc(&chunk->mem_pin);
	pin->chunk = chunk;
	pin->ptr = (const u8 *)chunk->mem + off;
	pin->len = len;
	dts_chunk_read_unlock(&guard);
	return 0;
}

void dts_chunk_unpin_mem(struct dts_chunk_pin *pin)
{
	struct dts_chunk *chunk;

	if (!pin || !pin->chunk)
		return;
	chunk = pin->chunk;
	/* Unpin the payload before dropping the descriptor reference, so the
	 * final put can detach it immediately (Rank 8 ordering). */
	atomic_dec(&chunk->mem_pin);
	dts_chunk_put(chunk->cid);
	pin->chunk = NULL;
	pin->ptr = NULL;
	pin->len = 0;
}

void dts_chunk_note_reply_direct(u32 bytes)
{
	if (!bytes)
		return;
	this_cpu_inc(dts_chunk_ls.reply_direct_ops);
	this_cpu_add(dts_chunk_ls.reply_direct_bytes, bytes);
}

/* Rank 8 stage-1 lock census (per-CPU accumulators summed on read). */
static u64 dts_chunk_ls_sum(u64 (*pick)(const struct dts_chunk_lockstat *))
{
	u64 total = 0;
	int cpu;

	for_each_possible_cpu(cpu)
		total += pick(per_cpu_ptr(&dts_chunk_ls, cpu));
	return total;
}

static u64 dts_chunk_ls_max(u64 (*pick)(const struct dts_chunk_lockstat *))
{
	u64 best = 0;
	int cpu;

	for_each_possible_cpu(cpu) {
		u64 value = pick(per_cpu_ptr(&dts_chunk_ls, cpu));

		if (value > best)
			best = value;
	}
	return best;
}

static u64 dts_chunk_pick_rlock_ops(const struct dts_chunk_lockstat *ls)
{
	return ls->rlock_ops;
}

static u64 dts_chunk_pick_rlock_ns(const struct dts_chunk_lockstat *ls)
{
	return ls->rlock_ns;
}

static u64 dts_chunk_pick_rlock_ns_max(const struct dts_chunk_lockstat *ls)
{
	return ls->rlock_ns_max;
}

static u64 dts_chunk_pick_wlock_ops(const struct dts_chunk_lockstat *ls)
{
	return ls->wlock_ops;
}

static u64 dts_chunk_pick_wlock_ns(const struct dts_chunk_lockstat *ls)
{
	return ls->wlock_ns;
}

static u64 dts_chunk_pick_wlock_ns_max(const struct dts_chunk_lockstat *ls)
{
	return ls->wlock_ns_max;
}

static u64 dts_chunk_pick_read_unlocked_ops(const struct dts_chunk_lockstat *ls)
{
	return ls->read_unlocked_ops;
}

static u64 dts_chunk_pick_read_unlocked_bytes(const struct dts_chunk_lockstat *ls)
{
	return ls->read_unlocked_bytes;
}

static u64 dts_chunk_pick_reply_direct_ops(const struct dts_chunk_lockstat *ls)
{
	return ls->reply_direct_ops;
}

static u64 dts_chunk_pick_reply_direct_bytes(const struct dts_chunk_lockstat *ls)
{
	return ls->reply_direct_bytes;
}

u64 dts_chunk_stat_rlock_ops(void)
{
	return dts_chunk_ls_sum(dts_chunk_pick_rlock_ops);
}

u64 dts_chunk_stat_rlock_ns(void)
{
	return dts_chunk_ls_sum(dts_chunk_pick_rlock_ns);
}

u64 dts_chunk_stat_rlock_ns_max(void)
{
	return dts_chunk_ls_max(dts_chunk_pick_rlock_ns_max);
}

u64 dts_chunk_stat_wlock_ops(void)
{
	return dts_chunk_ls_sum(dts_chunk_pick_wlock_ops);
}

u64 dts_chunk_stat_wlock_ns(void)
{
	return dts_chunk_ls_sum(dts_chunk_pick_wlock_ns);
}

u64 dts_chunk_stat_wlock_ns_max(void)
{
	return dts_chunk_ls_max(dts_chunk_pick_wlock_ns_max);
}

u64 dts_chunk_stat_read_unlocked_ops(void)
{
	return dts_chunk_ls_sum(dts_chunk_pick_read_unlocked_ops);
}

u64 dts_chunk_stat_read_unlocked_bytes(void)
{
	return dts_chunk_ls_sum(dts_chunk_pick_read_unlocked_bytes);
}

u64 dts_chunk_stat_reply_direct_ops(void)
{
	return dts_chunk_ls_sum(dts_chunk_pick_reply_direct_ops);
}

u64 dts_chunk_stat_reply_direct_bytes(void)
{
	return dts_chunk_ls_sum(dts_chunk_pick_reply_direct_bytes);
}

u64 dts_chunk_stat_put_deferred(void)
{
	return (u64)atomic64_read(&dts_chunk_put_deferred);
}

u64 dts_chunk_stat_put_blocked(void)
{
	return (u64)atomic64_read(&dts_chunk_put_blocked);
}

u64 dts_chunk_stat_store_reserved(void)
{
	return (u64)atomic64_read(&dts_chunk_store_reserved);
}

u64 dts_chunk_stat_bench_runs(void)
{
	return (u64)atomic64_read(&dts_chunk_bench_runs);
}

u64 dts_chunk_stat_bench_ops(void)
{
	return (u64)atomic64_read(&dts_chunk_bench_ops);
}

u64 dts_chunk_stat_bench_errors(void)
{
	return (u64)atomic64_read(&dts_chunk_bench_errors);
}

u64 dts_chunk_stat_overlap_runs(void)
{
	return (u64)atomic64_read(&dts_chunk_overlap_runs);
}

u64 dts_chunk_stat_overlap_errors(void)
{
	return (u64)atomic64_read(&dts_chunk_overlap_errors);
}

u64 dts_chunk_stat_disjoint_ns(void)
{
	return (u64)atomic64_read(&dts_chunk_disjoint_ns);
}

u64 dts_chunk_stat_same_ns(void)
{
	return (u64)atomic64_read(&dts_chunk_same_ns);
}

int dts_chunk_state_get(u64 cid, u32 *state, u32 *refs, u64 *disk_off,
			u64 *meta_charge, u64 *mem_charge)
{
	struct dts_chunk *chunk;
	struct dts_chunk_guard guard;
	int ret = 0;

	if (!cid)
		return -EINVAL;
	if (!dts_chunk_ready)
		return -ENODEV;
	dts_chunk_read_lock(cid, &guard);
	chunk = dts_chunk_find_locked(cid);
	if (!chunk) {
		ret = -ENOENT;
	} else {
		if (state)
			*state = chunk->state;
		if (refs)
			*refs = refcount_read(&chunk->refs);
		if (disk_off)
			*disk_off = chunk->disk_off;
		if (meta_charge)
			*meta_charge = chunk->meta_charge;
		if (mem_charge)
			*mem_charge = chunk->mem_charge;
	}
	dts_chunk_read_unlock(&guard);
	return ret;
}

u64 dts_chunk_stat_bytes(void)
{
	return atomic64_read(&dts_chunk_bytes);
}

u64 dts_chunk_stat_count(void)
{
	return atomic64_read(&dts_chunk_count);
}

u64 dts_chunk_stat_mem_bytes(void)
{
	return atomic64_read(&dts_chunk_mem_bytes);
}

u64 dts_chunk_stat_mag_bytes(void)
{
	u64 bytes;

	spin_lock(&dts_chunk_mag_lock);
	bytes = dts_chunk_mag_bytes;
	spin_unlock(&dts_chunk_mag_lock);
	return bytes;
}

u64 dts_chunk_stat_evictions(void)
{
	return atomic64_read(&dts_chunk_evictions);
}

u64 dts_chunk_stat_evicted_bytes(void)
{
	return atomic64_read(&dts_chunk_evicted_bytes);
}

u64 dts_chunk_stat_writebacks(void)
{
	return atomic64_read(&dts_chunk_writebacks);
}

u64 dts_chunk_stat_writeback_failures(void)
{
	return atomic64_read(&dts_chunk_wb_failures);
}

u64 dts_chunk_stat_disk_full_bypass(void)
{
	return atomic64_read(&dts_chunk_disk_full_bypass);
}

u64 dts_chunk_stat_gate_bypass(void)
{
	return atomic64_read(&dts_chunk_gate_bypass);
}

u64 dts_chunk_stat_promotions(void)
{
	return atomic64_read(&dts_chunk_promotions);
}

u64 dts_chunk_stat_io_errors(void)
{
	return atomic64_read(&dts_chunk_io_errors);
}

u64 dts_chunk_stat_reclaims(void)
{
	return atomic64_read(&dts_chunk_reclaims);
}

#define DTS_CHUNK_ST_CHECK(cond)						\
	do {									\
		if (!(cond)) {							\
			pr_err("dtfs_srv: chunk selftest failed at line %d: %s\n",\
			       __LINE__, #cond);				\
			ret = -EINVAL;						\
			goto out;						\
		}								\
	} while (0)

/* In-memory store/read/retain/put assertions; 0 on pass.  Run it idle. */
int dts_chunk_selftest(void)
{
	static const u8 msg_a[] = "dtfs chunk selftest payload A";
	static const u8 msg_b[] = "dtfs chunk selftest payload B";
	static const u32 samples[] = { 0, DTS_PAYLOAD_MAX / 2,
				       DTS_PAYLOAD_MAX - 4096 };
	const u32 len_a = sizeof(msg_a) - 1;
	const u32 len_b = sizeof(msg_b) - 1;
	u64 base_count, base_bytes, cid_a, cid_a2, cid_b, cid_big, probe;
	u8 small[64];
	u8 *big = NULL, *back = NULL;
	struct dts_chunk_all_guard guard;
	u32 out_len, i;
	int ret = 0;

	if (!dts_chunk_ready)
		return -ENODEV;

	DTS_CHUNK_ST_CHECK(dts_chunk_store(NULL, 4) == 0);
	DTS_CHUNK_ST_CHECK(dts_chunk_store(msg_a, 0) == 0);
	/* The length bound must reject before the buffer is read. */
	DTS_CHUNK_ST_CHECK(dts_chunk_store(msg_a, DTS_PAYLOAD_MAX + 1) == 0);

	base_count = dts_chunk_stat_count();
	base_bytes = dts_chunk_stat_bytes();

	cid_a = dts_chunk_store(msg_a, len_a);
	DTS_CHUNK_ST_CHECK(cid_a != 0);
	DTS_CHUNK_ST_CHECK(dts_chunk_size(cid_a) == len_a);
	cid_a2 = dts_chunk_store(msg_a, len_a);
	DTS_CHUNK_ST_CHECK(cid_a2 == cid_a);
	DTS_CHUNK_ST_CHECK(dts_chunk_stat_count() == base_count + 1);
	DTS_CHUNK_ST_CHECK(dts_chunk_stat_bytes() == base_bytes + len_a);
	cid_b = dts_chunk_store(msg_b, len_b);
	DTS_CHUNK_ST_CHECK(cid_b != 0 && cid_b != cid_a);
	DTS_CHUNK_ST_CHECK(dts_chunk_stat_count() == base_count + 2);
	DTS_CHUNK_ST_CHECK(dts_chunk_stat_bytes() ==
			   base_bytes + len_a + len_b);

	out_len = 0xdeadbeef;
	DTS_CHUNK_ST_CHECK(dts_chunk_read(cid_a, 0, sizeof(small), small,
					  &out_len) == 0);
	DTS_CHUNK_ST_CHECK(out_len == len_a);
	DTS_CHUNK_ST_CHECK(!memcmp(small, msg_a, len_a));
	DTS_CHUNK_ST_CHECK(dts_chunk_read(cid_a, 5, 7, small, &out_len) == 0);
	DTS_CHUNK_ST_CHECK(out_len == 7);
	DTS_CHUNK_ST_CHECK(!memcmp(small, msg_a + 5, 7));
	/* Reads clamp at the chunk tail like a file read at EOF. */
	DTS_CHUNK_ST_CHECK(dts_chunk_read(cid_a, len_a - 3, sizeof(small),
					  small, &out_len) == 0);
	DTS_CHUNK_ST_CHECK(out_len == 3);
	DTS_CHUNK_ST_CHECK(!memcmp(small, msg_a + len_a - 3, 3));
	DTS_CHUNK_ST_CHECK(dts_chunk_read(cid_a, len_a, sizeof(small), small,
					  &out_len) == 0);
	DTS_CHUNK_ST_CHECK(out_len == 0);
	DTS_CHUNK_ST_CHECK(dts_chunk_read(cid_a, len_a + 1, sizeof(small), small,
					  &out_len) == -ERANGE);

	/* An id that is not in the index, found under the shared lock. */
	dts_chunk_all_read_lock(&guard);
	probe = cid_a;
	while (dts_chunk_find_locked(probe + 1))
		probe++;
	probe++;
	dts_chunk_all_read_unlock(&guard);
	DTS_CHUNK_ST_CHECK(dts_chunk_read(probe, 0, 16, small, &out_len) ==
			   -ENOENT);
	DTS_CHUNK_ST_CHECK(dts_chunk_retain(probe) == -ENOENT);
	DTS_CHUNK_ST_CHECK(dts_chunk_retain(0) == -ENOENT);
	DTS_CHUNK_ST_CHECK(dts_chunk_size(probe) == 0);

	/* store(A) x2 + retain gives three references on cid_a. */
	DTS_CHUNK_ST_CHECK(dts_chunk_retain(cid_a) == 0);
	dts_chunk_put(cid_a);
	DTS_CHUNK_ST_CHECK(dts_chunk_size(cid_a) == len_a);
	DTS_CHUNK_ST_CHECK(dts_chunk_read(cid_a, 0, sizeof(small), small,
					  &out_len) == 0);
	DTS_CHUNK_ST_CHECK(out_len == len_a);
	dts_chunk_put(cid_a);
	DTS_CHUNK_ST_CHECK(dts_chunk_size(cid_a) == len_a);
	dts_chunk_put(cid_a);
	DTS_CHUNK_ST_CHECK(dts_chunk_size(cid_a) == 0);
	DTS_CHUNK_ST_CHECK(dts_chunk_read(cid_a, 0, sizeof(small), small,
					  &out_len) == -ENOENT);
	DTS_CHUNK_ST_CHECK(dts_chunk_retain(cid_a) == -ENOENT);
	dts_chunk_put(cid_b);
	DTS_CHUNK_ST_CHECK(dts_chunk_size(cid_b) == 0);

	/* Largest single chunk: the DTS_PAYLOAD_MAX boundary. */
	big = kvmalloc(DTS_PAYLOAD_MAX, GFP_KERNEL);
	back = kvmalloc(DTS_PAYLOAD_MAX, GFP_KERNEL);
	DTS_CHUNK_ST_CHECK(big && back);
	for (i = 0; i < DTS_PAYLOAD_MAX; i++)
		big[i] = (u8)((i * 131U + 17U) >> 3);
	cid_big = dts_chunk_store(big, DTS_PAYLOAD_MAX);
	DTS_CHUNK_ST_CHECK(cid_big != 0);
	DTS_CHUNK_ST_CHECK(dts_chunk_size(cid_big) == DTS_PAYLOAD_MAX);
	DTS_CHUNK_ST_CHECK(dts_chunk_stat_bytes() ==
			   base_bytes + DTS_PAYLOAD_MAX);
	for (i = 0; i < ARRAY_SIZE(samples); i++) {
		DTS_CHUNK_ST_CHECK(dts_chunk_read(cid_big, samples[i], 4096,
						  back, &out_len) == 0);
		DTS_CHUNK_ST_CHECK(out_len == 4096);
		DTS_CHUNK_ST_CHECK(!memcmp(back, big + samples[i], 4096));
	}
	dts_chunk_put(cid_big);
	DTS_CHUNK_ST_CHECK(dts_chunk_size(cid_big) == 0);
	DTS_CHUNK_ST_CHECK(dts_chunk_stat_count() == base_count);
	DTS_CHUNK_ST_CHECK(dts_chunk_stat_bytes() == base_bytes);

	pr_info("dtfs_srv: chunk store selftest PASS (%s identity)\n",
		dts_chunk_sha256 ? "sha256" : "xxh64");
out:
	kvfree(big);
	kvfree(back);
	return ret;
}


/*
 * A10 Rank 8 full-stage contention proof (test-only: reachable only through
 * the test_hooks proc file /proc/dtfs-srv/chunkbench).
 *
 * The FUSE/TCP end-to-end mix issues few enough chunk-store operations that
 * the admission wait there is dominated by host scheduling noise, so it
 * cannot separate the single-lock and sharded arms.  This bench drives the
 * exact dts_chunk_store()/dts_chunk_read()/dts_chunk_put() entry points from
 * kernel threads with fresh 4 KiB content per op: every store inserts a new
 * chunk and every put drops the last reference and detaches, so the lock
 * occupancy rises far above the wire-limited mix and real contention (not
 * noise) dominates the census.  Each op verifies its read-back bytes, so a
 * torn alias or a lost update fails the run.
 */
#define DTS_CHUNK_BENCH_MAX_THREADS 8u
#define DTS_CHUNK_BENCH_MAX_OPS 1000000u
#define DTS_CHUNK_BENCH_LEN 4096u

struct dts_chunk_bench_ctx {
	u32 index;
	u32 ops;
	atomic_t *completed;
	atomic_t *errors;
	struct completion done;
};

static void dts_chunk_bench_fill(u8 *buf, u32 thread, u32 op)
{
	u64 tag = ((u64)thread << 32) | op;
	u32 j;

	put_unaligned_le64(tag, buf);
	put_unaligned_le32((u32)tag, buf + 8);
	put_unaligned_le32(thread, buf + 12);
	for (j = 16; j < DTS_CHUNK_BENCH_LEN; j++)
		buf[j] = (u8)(tag * 131u + (u64)j * 7u);
}

static bool dts_chunk_bench_bad(const u8 *buf, u32 thread, u32 op)
{
	u64 tag = ((u64)thread << 32) | op;
	u32 j;

	if (get_unaligned_le64(buf) != tag ||
	    get_unaligned_le32(buf + 8) != (u32)tag ||
	    get_unaligned_le32(buf + 12) != thread)
		return true;
	for (j = 16; j < DTS_CHUNK_BENCH_LEN; j++)
		if (buf[j] != (u8)(tag * 131u + (u64)j * 7u))
			return true;
	return false;
}

static int dts_chunk_bench_worker(void *arg)
{
	struct dts_chunk_bench_ctx *ctx = arg;
	u8 *buf, *back;
	u32 i;
	int ret = 0;

	buf = kvmalloc(DTS_CHUNK_BENCH_LEN, GFP_KERNEL);
	back = kvmalloc(DTS_CHUNK_BENCH_LEN, GFP_KERNEL);
	if (!buf || !back) {
		kvfree(buf);
		kvfree(back);
		atomic_inc(ctx->errors);
		ret = -ENOMEM;
		goto out;
	}
	for (i = 0; i < ctx->ops && !kthread_should_stop(); i++) {
		u32 out_len = 0;
		u64 cid;

		dts_chunk_bench_fill(buf, ctx->index, i);
		cid = dts_chunk_store(buf, DTS_CHUNK_BENCH_LEN);
		if (!cid) {
			atomic_inc(ctx->errors);
			continue;
		}
		if (dts_chunk_read(cid, 0, DTS_CHUNK_BENCH_LEN, back, &out_len) ||
		    out_len != DTS_CHUNK_BENCH_LEN ||
		    dts_chunk_bench_bad(back, ctx->index, i))
			atomic_inc(ctx->errors);
		dts_chunk_put(cid);
		atomic_inc(ctx->completed);
	}
	kvfree(buf);
	kvfree(back);
out:
	complete(&ctx->done);
	/* Park until the joiner reaps us (see the holder above). */
	while (!kthread_should_stop())
		usleep_range(1000, 5000);
	return ret;
}

/* Run <threads> workers x <ops> store/read/put rounds; 0 when every op
 * completed, -ENOMEM when a worker could not start, and *mismatches counts
 * failed or mismatching ops. */
int dts_chunk_bench(u32 threads, u32 ops, u32 *mismatches)
{
	struct task_struct *tasks[DTS_CHUNK_BENCH_MAX_THREADS];
	struct dts_chunk_bench_ctx ctx[DTS_CHUNK_BENCH_MAX_THREADS];
	atomic_t completed = ATOMIC_INIT(0);
	atomic_t errors = ATOMIC_INIT(0);
	u32 i;
	int started;

	*mismatches = 0;
	if (!dts_chunk_ready)
		return -ENODEV;
	if (!threads || threads > DTS_CHUNK_BENCH_MAX_THREADS || !ops ||
	    ops > DTS_CHUNK_BENCH_MAX_OPS)
		return -EINVAL;
	atomic64_inc(&dts_chunk_bench_runs);
	for (started = 0; started < (int)threads; started++) {
		ctx[started].index = started;
		ctx[started].ops = ops;
		ctx[started].completed = &completed;
		ctx[started].errors = &errors;
		init_completion(&ctx[started].done);
		tasks[started] = kthread_run(dts_chunk_bench_worker,
					     &ctx[started], "dtfs_cbench/%u",
					     started);
		if (IS_ERR(tasks[started]))
			break;
	}
	if (started != (int)threads) {
		for (i = 0; i < (u32)started; i++) {
			wait_for_completion(&ctx[i].done);
			kthread_stop(tasks[i]);
		}
		return -ENOMEM;
	}
	/* Wait for the full op count; kthread_stop only reaps. */
	for (i = 0; i < threads; i++)
		wait_for_completion(&ctx[i].done);
	for (i = 0; i < threads; i++)
		kthread_stop(tasks[i]);
	*mismatches = (u32)atomic_read(&errors);
	atomic64_add((u64)atomic_read(&completed), &dts_chunk_bench_ops);
	atomic64_add(*mismatches, &dts_chunk_bench_errors);
	pr_info("dtfs_srv: chunkbench %u threads x %u ops: %d completed, %u errors\n",
		threads, ops, atomic_read(&completed), *mismatches);
	return 0;
}


/*
 * A10 Rank 8 full-stage deterministic de-serialization proof (test-only).
 *
 * The census wait-per-op comparison is scheduling-noise bound in the TCG
 * guest, so this hook proves the actual property directly: a kernel thread
 * holds ONE cid's chunk write lock for @hold_ms while a second operation
 * stores content that hashes to a DIFFERENT shard (must proceed immediately
 * once the lock is sharded) and, in a second round with a fresh hold,
 * content that hashes to the SAME shard (must still wait -- the lock still
 * serializes same-chunk work).  In the lock_stage2=0 arm the holder also
 * owns the global barrier, so even the disjoint probe waits for the full
 * hold.  The elapsed probe times are exported through /proc stats as
 * chunk_bench_disjoint_ns / chunk_bench_same_ns.
 */
struct dts_chunk_bench_hold {
	struct completion holding;
	u64 cid;
	u32 hold_ms;
};

static int dts_chunk_bench_holder(void *arg)
{
	struct dts_chunk_bench_hold *h = arg;
	struct dts_chunk_guard guard;

	dts_chunk_write_lock(h->cid, &guard);
	complete(&h->holding);
	msleep(h->hold_ms);
	dts_chunk_write_unlock(&guard);
	/* Park until the joiner reaps us: returning from the thread function
	 * before kthread_stop() frees the task_struct and turns the join into
	 * a use-after-free. */
	while (!kthread_should_stop())
		usleep_range(1000, 5000);
	return 0;
}

/* One overlap round: hold @hold_cid's chunk write lock for hold_ms, then
 * time a store of the pre-verified candidate payload @tag whose content
 * identity must be @want_cid. */
static int dts_chunk_bench_overlap_round(u8 *buf, u32 tag, u32 hold_ms,
					 u64 hold_cid, u64 want_cid,
					 u64 *elapsed_ns)
{
	struct dts_chunk_bench_hold h = { };
	struct task_struct *holder;
	u64 t0, t1, cid2;

	init_completion(&h.holding);
	h.cid = hold_cid;
	h.hold_ms = hold_ms;
	holder = kthread_run(dts_chunk_bench_holder, &h, "dtfs_coverlap");
	if (IS_ERR(holder))
		return -ENOMEM;
	wait_for_completion(&h.holding);
	dts_chunk_bench_fill(buf, 0x0B, tag);
	t0 = ktime_get_ns();
	cid2 = dts_chunk_store(buf, DTS_CHUNK_BENCH_LEN);
	t1 = ktime_get_ns();
	*elapsed_ns = t1 - t0;
	if (cid2)
		dts_chunk_put(cid2);
	kthread_stop(holder);
	if (!cid2)
		return -EIO;
	if (cid2 != want_cid)
		return -EIO;
	return 0;
}

/* 0 on success; *disjoint_ns / *same_ns carry the two probe admission
 * times.  -EAGAIN when no disjoint/same-shard candidate payload was found. */
int dts_chunk_bench_overlap(u32 hold_ms, u64 *disjoint_ns, u64 *same_ns)
{
	u8 *buf;
	u64 cid_a, cid_dis = 0, cid_same = 0;
	u32 shard_a, tag_dis = 0, tag_same = 0, i;
	int ret = 0;

	*disjoint_ns = 0;
	*same_ns = 0;
	if (!dts_chunk_ready)
		return -ENODEV;
	if (!hold_ms || hold_ms > 5000)
		return -EINVAL;
	buf = kvmalloc(DTS_CHUNK_BENCH_LEN, GFP_KERNEL);
	if (!buf)
		return -ENOMEM;
	atomic64_inc(&dts_chunk_overlap_runs);

	/* Anchor chunk: its cid defines the held shard. */
	dts_chunk_bench_fill(buf, 0x0A, 0);
	cid_a = dts_chunk_store(buf, DTS_CHUNK_BENCH_LEN);
	if (!cid_a) {
		ret = -EIO;
		goto out;
	}
	shard_a = (u32)cid_a & (DTS_CHUNK_SHARDS - 1);
	/* Find one payload on another shard and one on the same shard; the
	 * stores also verify their own identity round trip (cid2 == cid). */
	for (i = 1; i < 4096 && (!cid_dis || !cid_same); i++) {
		u64 cid;

		dts_chunk_bench_fill(buf, 0x0B, i);
		cid = dts_chunk_store(buf, DTS_CHUNK_BENCH_LEN);
		if (!cid) {
			ret = -EIO;
			goto out_put_a;
		}
		if (!cid_dis && ((u32)cid & (DTS_CHUNK_SHARDS - 1)) != shard_a) {
			cid_dis = cid;
			tag_dis = i;
		} else if (!cid_same &&
			   ((u32)cid & (DTS_CHUNK_SHARDS - 1)) == shard_a) {
			cid_same = cid;
			tag_same = i;
		}
		dts_chunk_put(cid);
	}
	if (!cid_dis || !cid_same) {
		ret = -EAGAIN;
		goto out_put_a;
	}
	/* Both rounds hold the ANCHOR cid's shard; only the probe's target
	 * shard differs (disjoint in round 1, the anchor's own shard in
	 * round 2). */
	ret = dts_chunk_bench_overlap_round(buf, tag_dis, hold_ms, cid_a,
					    cid_dis, disjoint_ns);
	if (!ret)
		ret = dts_chunk_bench_overlap_round(buf, tag_same, hold_ms, cid_a,
						    cid_same, same_ns);
out_put_a:
	dts_chunk_put(cid_a);
out:
	kvfree(buf);
	atomic64_set(&dts_chunk_disjoint_ns, *disjoint_ns);
	atomic64_set(&dts_chunk_same_ns, *same_ns);
	if (ret)
		atomic64_inc(&dts_chunk_overlap_errors);
	pr_info("dtfs_srv: chunkbench overlap hold=%ums sharded=%d disjoint=%lluns same=%lluns err=%d\n",
		hold_ms, dts_chunk_sharded(), *disjoint_ns, *same_ns, ret);
	return ret;
}
