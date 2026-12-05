// SPDX-License-Identifier: GPL-2.0-only
/*
 * DTFS hot-upgrade arbiter (A13 H3 skeleton).  See dtfs_srv_arbiter.h and
 * doc/design/srv-hot-upgrade.md §3–§4.
 *
 * Responsibilities implemented here (H3 skeleton, completed by H4/H8/H10):
 *  - the slot registry: slots register with their engine ops table and the
 *    arbiter holds one module reference per registered slot, so a live or
 *    prepared slot can never be rmmod'd underneath a handover;
 *  - the blob table (export streams) and the resource handle table
 *    (listener/accepted socket tokens with publish/take/put and ownership
 *    transfer at COMMIT);
 *  - the activation epoch counter (one monotonic number per activation) and
 *    the per-epoch frozen counter block + request sample ring (ABI minor 2)
 *    that attribute every request to the slot that served it;
 *  - the handover executor: probe → park → drain check → export → import →
 *    adopt → activate → COMMIT → retire, with per-stage watchdog budgets, a
 *    total-handover cap, and an abort path that resumes the old slot;
 *  - the test-only abort-injection hook and /proc evidence surfaces
 *    (status, requests) that drive and observe the same executor.
 *
 * Still not here (H10 control plane): generic-netlink commands 7–12 and the
 * /dev evidence categories, which belong to the Rust control-plane lane; the
 * test-only /proc files below drive the same executor synchronously.
 *
 * The arbiter never touches FS state: it never dereferences a slot's
 * inode/handle/chunk objects, never parses DTF1 and never enters the data
 * path.  It only moves opaque OS objects (struct socket/file/gen_pool/
 * kvmalloc payload) and opaque u64 tokens.
 */
#include <linux/completion.h>
#include <linux/fs.h>
#include <linux/genalloc.h>
#include <linux/idr.h>
#include <linux/kthread.h>
#include <linux/log2.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/net.h>
#include <linux/proc_fs.h>
#include <linux/sched.h>
#include <linux/socket.h>
#include <linux/uaccess.h>
#include <linux/vmalloc.h>
#include <net/sock.h>

#include "dtfs_srv_abi.h"
#include "dtfs_srv_arbiter.h"

/* Module parameters: the arbiter owns the configuration the first slot is
 * started with and the credential material handed to each active slot
 * through dtfs_slot_config.  auth_token follows the control-channel
 * discipline: never exported, never returned to userspace, never logged. */
static bool arb_test_hooks;
module_param_named(test_hooks, arb_test_hooks, bool, 0444);
MODULE_PARM_DESC(test_hooks, "expose /proc/dtfs-srv-arbiter/{handover,shutdown} (test only)");

static char *arb_auth_token;
module_param_named(auth_token, arb_auth_token, charp, 0400);
MODULE_PARM_DESC(auth_token, "AUTH bearer token handed to slots (never exported)");

#define DTFS_ARB_DEFAULT_MAX_CONNS 4096U
#define DTFS_ARB_MAX_CONNS_MAX 16384U

static unsigned long long arb_max_bytes = 256ULL << 20;
static unsigned int arb_max_conns = DTFS_ARB_DEFAULT_MAX_CONNS;
static unsigned int arb_pressure_wait_ms = 5000;
static unsigned int arb_zombie_grace_ms = 120000;
module_param_named(max_bytes, arb_max_bytes, ullong, 0444);
module_param_named(max_conns, arb_max_conns, uint, 0444);
MODULE_PARM_DESC(max_conns, "maximum concurrent DTF1 connections (default 4096, 1..16384)");
module_param_named(pressure_wait_ms, arb_pressure_wait_ms, uint, 0444);
module_param_named(zombie_grace_ms, arb_zombie_grace_ms, uint, 0444);

/* A13 H4/H8 stage watchdog budgets (design §4.7 defaults).  Every stage is
 * bounded: park() receives its budget as the deadline, export/import are
 * additionally bounded by the slot's own progress watchdog, and a stage
 * that returns successfully but overran its budget is treated as a timeout
 * and aborted.  The whole handover is capped by total_ms. */
static unsigned int arb_stage_probe_ms = 10000;
static unsigned int arb_stage_park_ms = 35000;
static unsigned int arb_stage_export_ms = 15000;
static unsigned int arb_stage_import_ms = 15000;
static unsigned int arb_stage_ready_ms = 5000;
static unsigned int arb_stage_commit_ms = 5000;
static unsigned int arb_total_ms = 90000;
module_param_named(stage_probe_ms, arb_stage_probe_ms, uint, 0444);
module_param_named(stage_park_ms, arb_stage_park_ms, uint, 0444);
module_param_named(stage_export_ms, arb_stage_export_ms, uint, 0444);
module_param_named(stage_import_ms, arb_stage_import_ms, uint, 0444);
module_param_named(stage_ready_ms, arb_stage_ready_ms, uint, 0444);
module_param_named(stage_commit_ms, arb_stage_commit_ms, uint, 0444);
module_param_named(total_ms, arb_total_ms, uint, 0444);

/* A13 H10 request sample ring capacity (power of two, 0 = sampling off;
 * design §6.2: default off, enabled by the gate). */
static unsigned int arb_request_samples;
module_param_named(request_samples, arb_request_samples, uint, 0444);
MODULE_PARM_DESC(request_samples,
		 "request sample ring capacity (power of two, 0 = off; test/evidence only)");

/* A13 H7 abort-injection hook (test only): force the handover executor to
 * fail at the numbered stage before performing it.  0 = off.  Values match
 * the stage being attempted: 1 probe, 2 park, 3 drain, 4 export, 5 import,
 * 6 ready (adopt/activate), 7 commit.  Writable so one loaded arbiter can
 * exercise several failure points. */
static unsigned int arb_inject_stage;
module_param_named(inject_stage, arb_inject_stage, uint, 0644);
MODULE_PARM_DESC(inject_stage,
		 "test-only: fail the handover at this stage (0 off, 1 probe .. 7 commit)");

struct arb_blob {
	u8 *data;
	u64 len;
	u64 cap;
};

struct arb_handle {
	u32 class;	/* enum dtfs_abi_handle_class */
	u64 owner;	/* slot id that published (and still owns) the object */
	void *ptr;
	u32 len;
	u32 refs;	/* publish owner ref + one per successful take */
};

struct arb_slot {
	u64 id;
	char name[32];
	struct module *owner;
	const struct dtfs_slot_ops_v1 *ops;
	u32 state;	/* enum dtfs_slot_state */
	u64 epoch;
	bool mod_ref;	/* arbiter holds a reference on @owner */
};

static DEFINE_MUTEX(arb_lock);		/* protects the three tables + slots */
static DEFINE_IDR(arb_blobs);
static DEFINE_IDR(arb_handles);
static DEFINE_IDR(arb_slots);

/* Handover executor state.  arb_ho_lock serializes handover/shutdown; the
 * executor never holds it across... it does hold it across the whole run,
 * which is fine: slot ops never call back into handover/shutdown.  The
 * ops tables (arb_lock) are separate locks and are only held briefly. */
static DEFINE_MUTEX(arb_ho_lock);
static struct arb_ho {
	bool active;
	u64 id;
	u64 old_slot;
	u64 new_slot;
	u64 blob;
	u32 phase;		/* enum dtfs_handover_phase */
	int err;
	/* A13 H4: the phase in which the handover failed and, per stage, the
	 * watchdog hits (overran budget / injected stall). */
	u32 abort_stage;	/* enum dtfs_handover_phase at abort */
	u32 wd_timeouts;
	bool inject_fired;
	u64 epoch_before;
	u64 epoch_after;
	/* Epoch assigned to the candidate at activate(); discarded on abort. */
	u64 pending_epoch;
	u64 t_start_ns;
	u64 t_park_ns;
	u64 t_export_ns;
	u64 t_import_ns;
	u64 t_ready_ns;
	u64 t_commit_ns;
	u64 export_bytes;
	u64 export_records;
	u32 conns_adopted;
	s64 last_progress_done;
} arb_ho;
static u64 arb_ho_seq;

static u64 arb_active;		/* slot id currently serving, 0 = none */
static u64 arb_epoch;		/* last assigned activation epoch */
static u64 arb_take_owner;	/* slot id allowed to handle_take right now */
static struct dtfs_slot_config arb_cfg;

/* ------------------------------------------- epoch blocks + request ring */

/* One frozen counter block per activation (design §6.3), kept in arbiter
 * memory so the numbers outlive the slot that accumulated them.  The last
 * ARB_EPOCH_HISTORY activations stay readable as sealed lines in the status
 * file; when the table fills, the lowest sealed epoch is reused (evidence,
 * not correctness state). */
#define ARB_EPOCH_HISTORY 32U

struct arb_epoch_rec {
	struct dtfs_epoch_block blk;
	u64 epoch;
	bool in_use;
	bool sealed;
};

static struct arb_epoch_rec arb_epochs[ARB_EPOCH_HISTORY];
static struct dtfs_epoch_block *arb_epoch_cur;	/* block of arb_active */
static struct dtfs_req_ring *arb_ring;		/* sample ring, NULL = off */

/* Caller holds arb_lock.  Zeroing a block is safe: the caller guarantees no
 * slot still accumulates on the record it hands out. */
static void arb_epoch_rec_init(struct arb_epoch_rec *rec, u64 epoch)
{
	memset(rec, 0, sizeof(*rec));
	rec->epoch = epoch;
	rec->blk.epoch = epoch;
	rec->in_use = true;
}

/* Caller holds arb_lock.  Find the block for @epoch, allocating a record on
 * first use; NULL when the epoch is 0 or the table is exhausted. */
static struct dtfs_epoch_block *arb_epoch_block_locked(u64 epoch)
{
	struct arb_epoch_rec *rec, *victim = NULL;

	if (!epoch)
		return NULL;
	for (rec = arb_epochs; rec < arb_epochs + ARB_EPOCH_HISTORY; rec++) {
		if (rec->in_use && rec->epoch == epoch)
			return &rec->blk;
		if (!rec->in_use && !victim)
			victim = rec;
	}
	if (!victim) {
		/* Reuse the lowest sealed epoch; a sealed epoch belongs to a
		 * slot that no longer dispatches. */
		for (rec = arb_epochs; rec < arb_epochs + ARB_EPOCH_HISTORY; rec++) {
			if (!rec->sealed)
				continue;
			if (!victim || rec->epoch < victim->epoch)
				victim = rec;
		}
	}
	if (!victim)
		return NULL;
	arb_epoch_rec_init(victim, epoch);
	return &victim->blk;
}

static struct dtfs_epoch_block *arb_epoch_block(u64 epoch)
{
	struct dtfs_epoch_block *blk;

	mutex_lock(&arb_lock);
	blk = arb_epoch_block_locked(epoch);
	mutex_unlock(&arb_lock);
	return blk;
}

/* Caller holds arb_lock.  Mark @epoch's record sealed (frozen evidence). */
static void arb_epoch_seal_locked(u64 epoch)
{
	struct arb_epoch_rec *rec;

	for (rec = arb_epochs; rec < arb_epochs + ARB_EPOCH_HISTORY; rec++) {
		if (rec->in_use && rec->epoch == epoch) {
			rec->sealed = true;
			return;
		}
	}
}

/* Caller holds arb_lock.  Drop an epoch that never committed (abort path):
 * the block is only discarded after the candidate's abort_import() returned
 * and its gate never opened, so nobody accumulates on it any more. */
static void arb_epoch_discard_locked(u64 epoch)
{
	struct arb_epoch_rec *rec;

	if (!epoch)
		return;
	for (rec = arb_epochs; rec < arb_epochs + ARB_EPOCH_HISTORY; rec++) {
		if (rec->in_use && rec->epoch == epoch && !rec->sealed) {
			rec->in_use = false;
			return;
		}
	}
}

static struct dtfs_req_ring *arb_request_ring(void)
{
	return arb_ring;
}

static void arb_ring_init(void)
{
	u32 cap = arb_request_samples;
	size_t bytes;

	if (!cap)
		return;
	if (!is_power_of_2(cap))
		cap = rounddown_pow_of_two(cap);
	cap = clamp_t(u32, cap, 16U, 65536U);
	bytes = struct_size(arb_ring, samples, cap);
	arb_ring = kvzalloc(bytes, GFP_KERNEL | __GFP_NOWARN);
	if (!arb_ring) {
		pr_warn("dtfs_srv_arbiter: request sample ring allocation failed; sampling off\n");
		return;
	}
	arb_ring->capacity = cap;
	arb_ring->mask = cap - 1;
	atomic64_set(&arb_ring->head, 0);
	atomic_set(&arb_ring->inflight, 0);
	pr_info("dtfs_srv_arbiter: request sample ring: %u entries\n", cap);
}

static void arb_ring_exit(void)
{
	kvfree(arb_ring);
	arb_ring = NULL;
}

/* ---------------------------------------------------------------- blobs */

static int arb_blob_alloc(u64 max_bytes, u64 *out_token)
{
	struct arb_blob *b;
	int id;

	if (!out_token || !max_bytes)
		return -EINVAL;
	b = kzalloc(sizeof(*b), GFP_KERNEL);
	if (!b)
		return -ENOMEM;
	b->cap = max_bytes;
	b->data = kvzalloc(b->cap, GFP_KERNEL | __GFP_NOWARN);
	if (!b->data) {
		kfree(b);
		return -ENOMEM;
	}
	mutex_lock(&arb_lock);
	id = idr_alloc(&arb_blobs, b, 1, 0, GFP_KERNEL);
	mutex_unlock(&arb_lock);
	if (id < 0) {
		kvfree(b->data);
		kfree(b);
		return id;
	}
	*out_token = (u64)id;
	return 0;
}

static int arb_blob_append(u64 token, const void *ptr, u32 len)
{
	struct arb_blob *b;
	int ret = 0;

	if (!ptr)
		return -EINVAL;
	mutex_lock(&arb_lock);
	b = idr_find(&arb_blobs, (int)token);
	if (!b)
		ret = -ENOENT;
	else if (b->len + len > b->cap)
		ret = -EFBIG;
	else {
		memcpy(b->data + b->len, ptr, len);
		b->len += len;
	}
	mutex_unlock(&arb_lock);
	return ret;
}

static int arb_blob_free(u64 token)
{
	struct arb_blob *b;

	mutex_lock(&arb_lock);
	b = idr_find(&arb_blobs, (int)token);
	if (b)
		idr_remove(&arb_blobs, (int)token);
	mutex_unlock(&arb_lock);
	if (!b)
		return -ENOENT;
	kvfree(b->data);
	kfree(b);
	return 0;
}

static int arb_blob_len(u64 token, u64 *out_len)
{
	struct arb_blob *b;
	int ret = 0;

	mutex_lock(&arb_lock);
	b = idr_find(&arb_blobs, (int)token);
	if (!b)
		ret = -ENOENT;
	else
		*out_len = b->len;
	mutex_unlock(&arb_lock);
	return ret;
}

static int arb_blob_read(u64 token, u64 off, void *dst, u32 len)
{
	struct arb_blob *b;
	int ret = 0;

	if (!dst)
		return -EINVAL;
	mutex_lock(&arb_lock);
	b = idr_find(&arb_blobs, (int)token);
	if (!b)
		ret = -ENOENT;
	else if (off > b->len || len > b->len - off)
		ret = -ERANGE;
	else
		memcpy(dst, b->data + off, len);
	mutex_unlock(&arb_lock);
	return ret;
}

/* -------------------------------------------------------------- handles */

static int arb_handle_publish(u32 class, void *ptr, u32 len, u64 *out_token)
{
	struct arb_handle *h;
	int id;

	if (!ptr || !out_token || class == DTFS_ABI_HANDLE_INVALID ||
	    class > DTFS_ABI_HANDLE_MEM)
		return -EINVAL;
	h = kzalloc(sizeof(*h), GFP_KERNEL);
	if (!h)
		return -ENOMEM;
	h->class = class;
	h->ptr = ptr;
	h->len = len;
	h->refs = 1;
	mutex_lock(&arb_lock);
	h->owner = arb_active;
	id = idr_alloc(&arb_handles, h, 1, 0, GFP_KERNEL);
	mutex_unlock(&arb_lock);
	if (id < 0) {
		kfree(h);
		return id;
	}
	*out_token = (u64)id;
	return 0;
}

static void *arb_handle_take(u64 token, u32 class, u32 *out_len)
{
	struct arb_handle *h;
	void *ptr = NULL;

	mutex_lock(&arb_lock);
	h = idr_find(&arb_handles, (int)token);
	/* Only the declared successor may take, only while it is adopting,
	 * and only tokens published by the slot it is taking over from. */
	if (h && h->class == class && arb_ho.active &&
	    arb_take_owner && arb_take_owner == arb_ho.new_slot &&
	    h->owner == arb_ho.old_slot) {
		h->refs++;
		ptr = h->ptr;
		if (out_len)
			*out_len = h->len;
	}
	mutex_unlock(&arb_lock);
	return ptr;
}

static int arb_handle_put(u64 token)
{
	struct arb_handle *h;
	int ret = 0;

	mutex_lock(&arb_lock);
	h = idr_find(&arb_handles, (int)token);
	if (!h || !h->refs)
		ret = -ENOENT;
	else
		h->refs--;
	mutex_unlock(&arb_lock);
	return ret;
}

/* Release the OS object a handle entry points at (shutdown path only: on
 * the abort path the publishing slot keeps owning the object). */
static void arb_handle_release(struct arb_handle *h)
{
	switch (h->class) {
	case DTFS_ABI_HANDLE_SOCKET:
		sock_release(h->ptr);
		break;
	case DTFS_ABI_HANDLE_FILE:
		filp_close(h->ptr, NULL);
		break;
	case DTFS_ABI_HANDLE_GEN_POOL:
		gen_pool_destroy(h->ptr);
		break;
	case DTFS_ABI_HANDLE_MEM:
		kvfree(h->ptr);
		break;
	default:
		break;
	}
}

/* Drop every handle a slot published.  @release closes the objects; it is
 * false on the abort path, where the publishing slot still owns them. */
static void arb_handles_drop_owned(u64 slot, bool release)
{
	struct arb_handle *h;
	int id;

	for (;;) {
		h = NULL;
		mutex_lock(&arb_lock);
		idr_for_each_entry(&arb_handles, h, id) {
			if (h->owner == slot)
				break;
		}
		if (!h) {
			mutex_unlock(&arb_lock);
			return;
		}
		idr_remove(&arb_handles, id);
		mutex_unlock(&arb_lock);
		if (release)
			arb_handle_release(h);
		kfree(h);
	}
}

/* At COMMIT the successor owns its sockets through its own connection
 * structures; the per-connection handle entries are stale from that moment
 * on (clients disconnect and the successor releases those sockets).  Drop
 * every transferred entry WITHOUT releasing the object, keeping only the
 * listener token so a later shutdown can close the adopted listener. */
static void arb_handles_commit_cleanup(u64 owner, u64 keep_token)
{
	struct arb_handle *h;
	int id;

	for (;;) {
		h = NULL;
		mutex_lock(&arb_lock);
		idr_for_each_entry(&arb_handles, h, id) {
			if (h->owner == owner && (u64)id != keep_token)
				break;
		}
		if (!h) {
			mutex_unlock(&arb_lock);
			return;
		}
		idr_remove(&arb_handles, id);
		mutex_unlock(&arb_lock);
		kfree(h);
	}
}

/* Ownership transfer at COMMIT (design §4.6): the successor becomes the
 * owner of every object the retired slot published. */
static void arb_handles_transfer(u64 from_slot, u64 to_slot)
{
	struct arb_handle *h;
	int id;

	mutex_lock(&arb_lock);
	idr_for_each_entry(&arb_handles, h, id) {
		if (h->owner == from_slot)
			h->owner = to_slot;
	}
	mutex_unlock(&arb_lock);
}

/* ------------------------------------------------------- misc upcalls */

static int arb_progress(u32 stage, u64 done, u64 total)
{
	WRITE_ONCE(arb_ho.last_progress_done, (s64)done);
	return 0;
}

static int arb_fault(u32 reason, int err)
{
	if (arb_ho.active && !arb_ho.err)
		arb_ho.err = err ? err : -EIO;
	pr_info("dtfs_srv_arbiter: slot fault reason=%u err=%d\n", reason, err);
	return 0;
}

static int arb_event(u32 code, u64 value)
{
	pr_info("dtfs_srv_arbiter: event code=%u value=%llu\n", code,
		(unsigned long long)value);
	return 0;
}

static u64 arb_epoch_now(void)
{
	return READ_ONCE(arb_epoch);
}

static int arb_slot_register(const char *name, struct module *owner,
			     const struct dtfs_slot_ops_v1 *ops, __u32 flags,
			     __u64 *out_slot);

static int arb_slot_unregister(__u64 slot);

struct dtfs_arbiter_ops_v1 dtfs_core_ops_v1 = {
	.abi_major = DTFS_SRV_ABI_MAJOR,
	.abi_minor = DTFS_SRV_ABI_MINOR,
	.blob_alloc = arb_blob_alloc,
	.blob_append = arb_blob_append,
	.blob_free = arb_blob_free,
	.handle_publish = arb_handle_publish,
	.handle_take = arb_handle_take,
	.handle_put = arb_handle_put,
	.progress = arb_progress,
	.fault = arb_fault,
	.event = arb_event,
	.epoch = arb_epoch_now,
	/* minor-1 tail */
	.blob_len = arb_blob_len,
	.blob_read = arb_blob_read,
	.slot_register = arb_slot_register,
	.slot_unregister = arb_slot_unregister,
	/* minor-2 tail */
	.epoch_block = arb_epoch_block,
	.request_ring = arb_request_ring,
};
EXPORT_SYMBOL_GPL(dtfs_core_ops_v1);

/* ------------------------------------------------------------- registry */

static void arb_cfg_init(void)
{
	memset(&arb_cfg, 0, sizeof(arb_cfg));
	arb_cfg.max_bytes = arb_max_bytes;
	arb_cfg.cap_bytes = arb_max_bytes;
	arb_cfg.max_conns = clamp_val(arb_max_conns, 1U, DTFS_ARB_MAX_CONNS_MAX);
	arb_cfg.pressure_wait_ms = arb_pressure_wait_ms;
	arb_cfg.zombie_grace_ms = arb_zombie_grace_ms;
	arb_cfg.auth_token = arb_auth_token;
	arb_cfg.auth_token_len = arb_auth_token ? strlen(arb_auth_token) : 0;
}

static int arb_slot_register(const char *name, struct module *owner,
			     const struct dtfs_slot_ops_v1 *ops, __u32 flags,
			     __u64 *out_slot)
{
	struct arb_slot *slot, *active = NULL;
	int ret = 0, id;

	if (!name || !owner || !ops || !out_slot)
		return -EINVAL;
	if (ops->abi_major != DTFS_SRV_ABI_MAJOR ||
	    ops->abi_minor > DTFS_SRV_ABI_MINOR)
		return -EPROTONOSUPPORT;
	/* The slot must have installed this arbiter's upcall table. */
	if (ops->core != &dtfs_core_ops_v1)
		return -EINVAL;
	slot = kzalloc(sizeof(*slot), GFP_KERNEL);
	if (!slot)
		return -ENOMEM;
	strscpy(slot->name, name, sizeof(slot->name));
	slot->owner = owner;
	slot->ops = ops;
	slot->state = DTFS_SLOT_STATE_COLD;
	if (!try_module_get(owner)) {
		kfree(slot);
		return -ENODEV;
	}
	slot->mod_ref = true;
	mutex_lock(&arb_ho_lock);
	mutex_lock(&arb_lock);
	active = arb_active ? idr_find(&arb_slots, (int)arb_active) : NULL;
	id = idr_alloc(&arb_slots, slot, 1, 0, GFP_KERNEL);
	if (id >= 0)
		slot->id = (u64)id;
	mutex_unlock(&arb_lock);
	if (id < 0) {
		mutex_unlock(&arb_ho_lock);
		module_put(owner);
		kfree(slot);
		return id;
	}

	/* First slot in: probe and cold-start it right away (managed START).
	 * With an active slot present the new one waits as the handover
	 * candidate. */
	if (!active) {
		ret = ops->probe(&arb_cfg);
		if (!ret) {
			struct dtfs_epoch_block *blk;
			u64 epoch;

			/* A13 H10: the counter block exists before start() so
			 * the slot can attach to it while building FS state. */
			mutex_lock(&arb_lock);
			epoch = ++arb_epoch;
			blk = arb_epoch_block_locked(epoch);
			mutex_unlock(&arb_lock);
			slot->epoch = epoch;
			ret = ops->start(&arb_cfg, epoch);
			if (!ret) {
				mutex_lock(&arb_lock);
				slot->state = DTFS_SLOT_STATE_ACTIVE;
				arb_active = slot->id;
				arb_epoch_cur = blk;
				mutex_unlock(&arb_lock);
			} else {
				mutex_lock(&arb_lock);
				arb_epoch_discard_locked(epoch);
				mutex_unlock(&arb_lock);
			}
		}
		if (ret) {
			mutex_lock(&arb_lock);
			idr_remove(&arb_slots, (int)slot->id);
			mutex_unlock(&arb_lock);
			mutex_unlock(&arb_ho_lock);
			module_put(owner);
			kfree(slot);
			return ret;
		}
	}
	pr_info("dtfs_srv_arbiter: slot %llu (%s) registered, %s\n",
		(unsigned long long)slot->id, slot->name,
		arb_active == slot->id ? "active" : "candidate");
	*out_slot = slot->id;
	mutex_unlock(&arb_ho_lock);
	return 0;
}

static int arb_slot_unregister(__u64 slot_id)
{
	struct arb_slot *slot;

	mutex_lock(&arb_lock);
	slot = idr_find(&arb_slots, (int)slot_id);
	if (slot && slot->id == arb_active) {
		mutex_unlock(&arb_lock);
		return -EBUSY;
	}
	if (slot)
		idr_remove(&arb_slots, (int)slot->id);
	mutex_unlock(&arb_lock);
	if (!slot)
		return -ENOENT;
	arb_handles_drop_owned(slot->id, false);
	if (slot->mod_ref)
		module_put(slot->owner);
	pr_info("dtfs_srv_arbiter: slot %llu (%s) unregistered\n",
		(unsigned long long)slot->id, slot->name);
	kfree(slot);
	return 0;
}

/* ---------------------------------------------------------- handover */

static int arb_ho_progress_cb(u32 stage, u64 done, u64 total)
{
	WRITE_ONCE(arb_ho.last_progress_done, (s64)done);
	return 0;
}

/* A13 H4/H8 bounded stage watchdog: a stage that returned successfully but
 * overran its budget is a timeout and aborts the handover (design §4.7).
 * A flag records the hit for the evidence line. */
static int arb_ho_stage_over(u64 t_stage, unsigned int budget_ms, u32 stage)
{
	if (!budget_ms)
		return 0;
	if (ktime_get_ns() - t_stage <= (u64)budget_ms * NSEC_PER_MSEC)
		return 0;
	arb_ho.wd_timeouts++;
	pr_warn("dtfs_srv_arbiter: handover %llu stage %u overran %ums budget\n",
		(unsigned long long)arb_ho.id, stage, budget_ms);
	return -ETIMEDOUT;
}

/* A13 H7 abort injection (test only): fail at the numbered stage before the
 * stage performs any work.  The normal abort path then runs unchanged.
 * Also enforces the whole-handover budget (design §4.7 total_ms): every
 * stage entry re-checks it, so a sequence of individually-legal stages can
 * never stretch the freeze past the cap. */
#define ARB_INJ_PROBE 1U
#define ARB_INJ_PARK 2U
#define ARB_INJ_DRAIN 3U
#define ARB_INJ_EXPORT 4U
#define ARB_INJ_IMPORT 5U
#define ARB_INJ_READY 6U
#define ARB_INJ_COMMIT 7U

static int arb_ho_inject(u32 stage)
{
	if (READ_ONCE(arb_inject_stage) == stage) {
		arb_ho.inject_fired = true;
		pr_info("dtfs_srv_arbiter: handover %llu injected failure at stage %u\n",
			(unsigned long long)arb_ho.id, stage);
		return -EIO;
	}
	if (arb_total_ms &&
	    ktime_get_ns() - arb_ho.t_start_ns >
		    (u64)arb_total_ms * NSEC_PER_MSEC) {
		arb_ho.wd_timeouts++;
		pr_warn("dtfs_srv_arbiter: handover %llu exceeded total budget %ums at stage %u\n",
			(unsigned long long)arb_ho.id, arb_total_ms, stage);
		return -ETIMEDOUT;
	}
	return 0;
}

static void arb_ho_abort(struct arb_slot *old, struct arb_slot *new,
			 int err)
{
	int ret;

	arb_ho.err = err;
	arb_ho.abort_stage = arb_ho.phase;
	arb_ho.phase = DTFS_HANDOVER_ABORTED;
	if (arb_ho.blob) {
		arb_blob_free(arb_ho.blob);
		arb_ho.blob = 0;
	}
	if (new) {
		/* Bounded by design at 1 s; a failing candidate is poisoned
		 * and never called again. */
		ret = new->ops->abort_import(err < 0 ? -err : err);
		if (ret) {
			mutex_lock(&arb_lock);
			new->state = DTFS_SLOT_STATE_POISONED;
			mutex_unlock(&arb_lock);
		} else {
			mutex_lock(&arb_lock);
			new->state = DTFS_SLOT_STATE_COLD;
			mutex_unlock(&arb_lock);
		}
	}
	/* The candidate never opened its dispatch gate, so the epoch block
	 * handed out at activate() carries no requests.  The candidate's
	 * abort_import() already dropped its pointer; discard the record so
	 * the next attempt starts from a zeroed block. */
	if (arb_ho.pending_epoch) {
		mutex_lock(&arb_lock);
		arb_epoch_discard_locked(arb_ho.pending_epoch);
		mutex_unlock(&arb_lock);
		arb_ho.pending_epoch = 0;
	}
	if (old) {
		/* The old slot never stopped serving its own state; just
		 * reopen the gate.  Failure here is fatal by design. */
		ret = old->ops->resume();
		if (ret)
			pr_err("dtfs_srv_arbiter: resume failed: %d\n", ret);
	}
	/* Objects published by the old slot during the failed export are
	 * its own again; drop the stale tokens without closing anything. */
	if (old)
		arb_handles_drop_owned(old->id, false);
	pr_info("dtfs_srv_arbiter: handover %llu aborted at stage %u err=%d (wd_timeouts=%u injected=%d), old slot %s resumed\n",
		(unsigned long long)arb_ho.id, arb_ho.abort_stage, err,
		arb_ho.wd_timeouts, arb_ho.inject_fired ? 1 : 0,
		old ? old->name : "none");
}

/* Return the HANDOVER_ENV record of the exported stream, if any. */
static int arb_ho_parse_env(struct arb_blob *b, const void **payload,
			    u32 *len)
{
	struct dtfs_state_hdr *hdr;
	const struct dtfs_state_rec_hdr *rh;
	u32 at;

	if (!b || b->len < DTFS_SRV_STATE_HDR_BYTES)
		return -EPROTO;
	hdr = (struct dtfs_state_hdr *)b->data;
	if (hdr->magic != DTFS_SRV_STATE_MAGIC ||
	    hdr->hdr_bytes != DTFS_SRV_STATE_HDR_BYTES)
		return -EPROTO;
	at = DTFS_SRV_STATE_HDR_BYTES;
	while (at + sizeof(*rh) <= b->len) {
		rh = (const struct dtfs_state_rec_hdr *)(b->data + at);
		if (rh->len > b->len - at - sizeof(*rh))
			return -EPROTO;
		if (rh->type == DTFS_SRV_REC_HANDOVER_ENV) {
			const void *p = b->data + at + sizeof(*rh);
			u64 listener, epoch;
			u32 count;
			int ret;

			if (!(rh->flags & DTFS_SRV_REC_F_OPTIONAL))
				return -EPROTO;
			ret = dtfs_state_handover_env_check(p, rh->len,
							    &listener, &count,
							    &epoch);
			if (ret)
				return ret;
			*payload = p;
			*len = rh->len;
			return 0;
		}
		if (rh->type == DTFS_SRV_REC_END)
			break;
		at += sizeof(*rh) + rh->len;
	}
	return -ENOENT;
}

/* The H3 handover executor (design §4.1).  Runs synchronously in the
 * /proc writer's process context, serialized by arb_ho_lock. */
static int arb_handover_run(void)
{
	struct arb_slot *old = NULL, *new = NULL;
	const struct dtfs_slot_ops_v1 *oops, *nops;
	struct arb_blob *blob;
	struct dtfs_slot_env env;
	const void *env_payload = NULL;
	u32 env_len = 0;
	u64 t0;
	int ret = 0, id, env_ret;

	mutex_lock(&arb_ho_lock);
	if (arb_ho.active) {
		ret = -EBUSY;
		goto out_unlock;
	}
	mutex_lock(&arb_lock);
	if (arb_active)
		old = idr_find(&arb_slots, (int)arb_active);
	idr_for_each_entry(&arb_slots, new, id) {
		/* Only a never-activated slot can be a candidate: a retired
		 * slot's FS state (and its module's teardown) is gone. */
		if (new->id != arb_active &&
		    (new->state == DTFS_SLOT_STATE_COLD ||
		     new->state == DTFS_SLOT_STATE_PREPARED))
			break;
	}
	if (new && new->id == arb_active)
		new = NULL;
	mutex_unlock(&arb_lock);
	if (!old || !new) {
		ret = -ENODEV;
		goto out_unlock;
	}
	oops = old->ops;
	nops = new->ops;
	memset(&arb_ho, 0, sizeof(arb_ho));
	arb_ho.active = true;
	arb_ho.id = ++arb_ho_seq;
	arb_ho.old_slot = old->id;
	arb_ho.new_slot = new->id;
	arb_ho.epoch_before = old->epoch;
	arb_ho.phase = DTFS_HANDOVER_PREPARED;
	t0 = ktime_get_ns();
	arb_ho.t_start_ns = t0;
	pr_info("dtfs_srv_arbiter: handover %llu: slot %s -> slot %s\n",
		(unsigned long long)arb_ho.id, old->name, new->name);

	/* PREPARE: offline self-check of the candidate. */
	ret = arb_ho_inject(ARB_INJ_PROBE);
	if (!ret)
		ret = nops->probe(&arb_cfg);
	if (ret) {
		pr_err("dtfs_srv_arbiter: candidate probe failed: %d\n", ret);
		goto out_abort;
	}
	ret = arb_ho_stage_over(t0, arb_stage_probe_ms, DTFS_HANDOVER_PREPARED);
	if (ret)
		goto out_abort;

	/* PARK: stop accept, park every connection at a request boundary.
	 * The stage budget is the deadline the slot must honour. */
	arb_ho.phase = DTFS_HANDOVER_PARKING;
	{
		u64 t_stage = ktime_get_ns();

		ret = arb_ho_inject(ARB_INJ_PARK);
		if (!ret)
			ret = oops->park(arb_stage_park_ms);
		arb_ho.t_park_ns = ktime_get_ns() - t0;
		if (!ret)
			ret = arb_ho_stage_over(t_stage, arb_stage_park_ms,
						DTFS_HANDOVER_PARKING);
		else if (ret == -ETIMEDOUT)
			arb_ho.wd_timeouts++;
	}
	if (ret) {
		pr_err("dtfs_srv_arbiter: park failed: %d\n", ret);
		goto out_abort;
	}
	arb_ho.phase = DTFS_HANDOVER_DRAINED;
	{
		u64 t_stage = ktime_get_ns();

		ret = arb_ho_inject(ARB_INJ_DRAIN);
		if (!ret)
			ret = oops->drain_done();
		if (!ret)
			ret = arb_ho_stage_over(t_stage, arb_stage_ready_ms,
						DTFS_HANDOVER_DRAINED);
	}
	if (ret) {
		pr_err("dtfs_srv_arbiter: drain check failed: %d\n", ret);
		goto out_abort;
	}

	/* EXPORT: the old slot serializes its state into an arbiter blob and
	 * (as part of the same stream) publishes its listener/connection
	 * socket tokens in the HANDOVER_ENV record. */
	arb_ho.phase = DTFS_HANDOVER_EXPORTED;
	ret = arb_ho_inject(ARB_INJ_EXPORT);
	if (ret)
		goto out_abort;
	ret = arb_blob_alloc(64ULL << 20, &arb_ho.blob);
	if (ret)
		goto out_abort;
	{
		u64 t_stage = ktime_get_ns();

		ret = oops->export_state(arb_ho.blob, arb_ho_progress_cb);
		arb_ho.t_export_ns = ktime_get_ns() - t0;
		if (!ret)
			ret = arb_ho_stage_over(t_stage, arb_stage_export_ms,
						DTFS_HANDOVER_EXPORTED);
	}
	if (ret) {
		pr_err("dtfs_srv_arbiter: export failed: %d\n", ret);
		goto out_abort;
	}
	mutex_lock(&arb_lock);
	blob = idr_find(&arb_blobs, (int)arb_ho.blob);
	arb_ho.export_bytes = blob ? blob->len : 0;
	if (blob && blob->len >= DTFS_SRV_STATE_HDR_BYTES) {
		const struct dtfs_state_hdr *hdr = (const void *)blob->data;

		if (hdr->magic == DTFS_SRV_STATE_MAGIC)
			arb_ho.export_records = hdr->rec_count;
	}
	mutex_unlock(&arb_lock);
	env_ret = blob ? arb_ho_parse_env(blob, &env_payload, &env_len) : -EPROTO;
	if (env_ret) {
		pr_err("dtfs_srv_arbiter: export stream has no usable env record: %d\n",
		       env_ret);
		ret = env_ret;
		goto out_abort;
	}

	/* IMPORT: the candidate rebuilds and validates the whole state. */
	arb_ho.phase = DTFS_HANDOVER_IMPORTED;
	ret = arb_ho_inject(ARB_INJ_IMPORT);
	if (ret)
		goto out_abort;
	{
		u64 t_stage = ktime_get_ns();

		ret = nops->import_state(arb_ho.blob);
		arb_ho.t_import_ns = ktime_get_ns() - t0;
		if (!ret)
			ret = arb_ho_stage_over(t_stage, arb_stage_import_ms,
						DTFS_HANDOVER_IMPORTED);
	}
	if (ret) {
		pr_err("dtfs_srv_arbiter: import failed: %d\n", ret);
		goto out_abort;
	}

	/* READY: hand the candidate the listener token (conn tokens and
	 * half-frame bytes already arrived inside the state stream), then
	 * start its threads with the dispatch gate closed. */
	arb_ho.phase = DTFS_HANDOVER_READY;
	ret = arb_ho_inject(ARB_INJ_READY);
	if (ret)
		goto out_abort;
	{
		const struct dtfs_state_handover_env *e = env_payload;
		struct dtfs_slot_env envv;
		u64 t_stage = ktime_get_ns();
		u64 epoch = arb_epoch + 1;	/* committed below */

		memset(&envv, 0, sizeof(envv));
		envv.listener_token = e->listener_token;
		envv.conn_count = e->conn_count;
		envv.epoch = epoch;
		arb_ho.conns_adopted = e->conn_count;
		env = envv;
		/* The candidate attaches its epoch block inside activate();
		 * remember the epoch so an abort can discard the record. */
		arb_ho.pending_epoch = epoch;
		mutex_lock(&arb_lock);
		arb_take_owner = new->id;
		mutex_unlock(&arb_lock);
		ret = nops->adopt_env(&env);
		mutex_lock(&arb_lock);
		arb_take_owner = 0;
		mutex_unlock(&arb_lock);
		if (!ret)
			ret = nops->activate(epoch);
		if (!ret)
			ret = arb_ho_stage_over(t_stage, arb_stage_ready_ms,
						DTFS_HANDOVER_READY);
	}
	if (ret) {
		pr_err("dtfs_srv_arbiter: activate/adopt failed: %d\n", ret);
		goto out_abort;
	}
	arb_ho.t_ready_ns = ktime_get_ns() - t0;

	/* COMMIT: irreversible.  New epoch, gate opens, old slot retires
	 * with detach-only semantics for the handed-over sockets. */
	ret = arb_ho_inject(ARB_INJ_COMMIT);
	if (ret)
		goto out_abort;
	{
		u64 t_stage = ktime_get_ns();
		u64 epoch = ++arb_epoch;

		ret = nops->commit(epoch);
		if (ret) {
			/* commit failed before the gate opened: still
			 * abortable. */
			pr_err("dtfs_srv_arbiter: commit failed: %d\n", ret);
			goto out_abort;
		}
		arb_ho.epoch_after = epoch;
		arb_ho.pending_epoch = 0;
		arb_ho.t_commit_ns = ktime_get_ns() - t0;
		if (arb_ho_stage_over(t_stage, arb_stage_commit_ms,
				      DTFS_HANDOVER_READY))
			/* The gate is open: record the overrun but never
			 * abort after COMMIT (design §4.6). */
			pr_warn("dtfs_srv_arbiter: commit overran its budget (post-COMMIT, not abortable)\n");
		mutex_lock(&arb_lock);
		new->state = DTFS_SLOT_STATE_ACTIVE;
		new->epoch = epoch;
		old->state = DTFS_SLOT_STATE_RETIRED;
		arb_active = new->id;
		/* Seal the old epoch's evidence block and make the new
		 * epoch's block the live one. */
		arb_epoch_seal_locked(old->epoch);
		arb_epoch_cur = arb_epoch_block_locked(epoch);
		mutex_unlock(&arb_lock);
		arb_handles_transfer(old->id, new->id);
		arb_handles_commit_cleanup(new->id,
					   ((const struct dtfs_state_handover_env *)
					    env_payload)->listener_token);
	}
	arb_ho.phase = DTFS_HANDOVER_COMMITTED;

	ret = oops->retire(DTFS_ARB_RETIRE_HANDOVER);
	if (ret)
		pr_warn("dtfs_srv_arbiter: old slot retire failed: %d\n", ret);
	/* The old slot is done; let its module unload. */
	if (old->mod_ref) {
		old->mod_ref = false;
		module_put(old->owner);
	}
	if (arb_ho.blob) {
		arb_blob_free(arb_ho.blob);
		arb_ho.blob = 0;
	}
	pr_info("dtfs_srv_arbiter: handover %llu committed: slot %s retired, slot %s active epoch %llu (park=%llums export=%llums import=%llums ready=%llums commit=%llums bytes=%llu)\n",
		(unsigned long long)arb_ho.id, old->name, new->name,
		(unsigned long long)arb_ho.epoch_after,
		(unsigned long long)(arb_ho.t_park_ns / NSEC_PER_MSEC),
		(unsigned long long)(arb_ho.t_export_ns > arb_ho.t_park_ns ?
				     (arb_ho.t_export_ns - arb_ho.t_park_ns) / NSEC_PER_MSEC : 0),
		(unsigned long long)(arb_ho.t_import_ns > arb_ho.t_export_ns ?
				     (arb_ho.t_import_ns - arb_ho.t_export_ns) / NSEC_PER_MSEC : 0),
		(unsigned long long)(arb_ho.t_ready_ns > arb_ho.t_import_ns ?
				     (arb_ho.t_ready_ns - arb_ho.t_import_ns) / NSEC_PER_MSEC : 0),
		(unsigned long long)(arb_ho.t_commit_ns > arb_ho.t_ready_ns ?
				     (arb_ho.t_commit_ns - arb_ho.t_ready_ns) / NSEC_PER_MSEC : 0),
		(unsigned long long)arb_ho.export_bytes);
	goto out_done;

out_abort:
	arb_ho_abort(old, new, ret);
out_done:
	arb_ho.active = false;
out_unlock:
	mutex_unlock(&arb_ho_lock);
	return ret;
}

static u64 arb_stage_ms(u64 end_ns, u64 start_ns)
{
	return end_ns > start_ns ? (end_ns - start_ns) / NSEC_PER_MSEC : 0;
}

/* Test-only teardown helper: drop every registered slot that is not the
 * active one (cold candidates, prepared candidates, poisoned candidates),
 * releasing the arbiter's module reference so the VM can unload them.  A
 * slot module's exit then reaches slot_unregister() -> -ENOENT, which it
 * already tolerates.  Never called on the product path. */
static void arb_slots_drop_inactive(void)
{
	struct arb_slot *slot;
	int id;

	for (;;) {
		slot = NULL;
		mutex_lock(&arb_lock);
		idr_for_each_entry(&arb_slots, slot, id) {
			if (slot->id != arb_active)
				break;
		}
		if (!slot || slot->id == arb_active) {
			mutex_unlock(&arb_lock);
			return;
		}
		idr_remove(&arb_slots, id);
		mutex_unlock(&arb_lock);
		arb_handles_drop_owned(slot->id, false);
		if (slot->mod_ref) {
			slot->mod_ref = false;
			module_put(slot->owner);
		}
		pr_info("dtfs_srv_arbiter: slot %llu (%s) dropped (state=%u)\n",
			(unsigned long long)slot->id, slot->name, slot->state);
		kfree(slot);
	}
}

/* Test-only shutdown: retire the active slot, close every resource it
 * published and release its module reference, leaving the registered slot
 * table empty of an active slot.  This is the VM teardown path, not a
 * product operation (a real deployment stops the whole stack). */
static int arb_shutdown_run(void)
{
	struct arb_slot *slot;
	char name[32];
	int ret;

	mutex_lock(&arb_ho_lock);
	if (arb_ho.active) {
		mutex_unlock(&arb_ho_lock);
		return -EBUSY;
	}
	mutex_lock(&arb_lock);
	slot = arb_active ? idr_find(&arb_slots, (int)arb_active) : NULL;
	mutex_unlock(&arb_lock);
	if (!slot) {
		mutex_unlock(&arb_ho_lock);
		return -ENODEV;
	}
	strscpy(name, slot->name, sizeof(name));
	ret = slot->ops->retire(DTFS_ARB_RETIRE_SHUTDOWN);
	mutex_lock(&arb_lock);
	slot->state = DTFS_SLOT_STATE_RETIRED;
	arb_active = 0;
	/* Seal the last evidence block; the counters stay readable. */
	arb_epoch_seal_locked(slot->epoch);
	arb_epoch_cur = NULL;
	mutex_unlock(&arb_lock);
	/* retire(SHUTDOWN) already ran dts_server_stop() closing the listener
	 * and every client socket owned by the slot; drop any retained handle
	 * table entries without double-releasing those sockets. */
	arb_handles_drop_owned(slot->id, false);
	if (slot->mod_ref) {
		slot->mod_ref = false;
		module_put(slot->owner);
	}
	arb_slots_drop_inactive();
	mutex_unlock(&arb_ho_lock);
	pr_info("dtfs_srv_arbiter: slot %s shut down (retire %d)\n", name, ret);
	return ret;
}

/* ---------------------------------------------------------------- /proc */

/* A13 H10: per-epoch evidence.  Flat key lines (design §6.3) for the block
 * the active slot is accumulating on, plus one sealed line per finished
 * activation so both sides of a handover stay attributable. */
static void arb_epoch_show(struct seq_file *m)
{
	struct arb_epoch_rec *rec;
	const struct dtfs_epoch_block *blk = arb_epoch_cur;
	struct arb_slot *slot;

	if (!blk) {
		seq_puts(m, "epoch_current 0\n");
		seq_puts(m, "epoch_requests 0\n");
		seq_puts(m, "epoch_errors 0\n");
	} else {
		seq_printf(m, "epoch_current %llu\n",
			   (unsigned long long)READ_ONCE(blk->epoch));
		seq_printf(m, "epoch_requests %lld\n",
			   atomic64_read(&blk->requests));
		seq_printf(m, "epoch_errors %lld\n",
			   atomic64_read(&blk->errors));
		seq_printf(m, "epoch_bytes_read %lld\n",
			   atomic64_read(&blk->bytes_read));
		seq_printf(m, "epoch_bytes_written %lld\n",
			   atomic64_read(&blk->bytes_written));
		seq_printf(m, "epoch_max_request_ns %lld\n",
			   atomic64_read(&blk->max_request_ns));
		seq_printf(m, "epoch_max_gap_ns %lld\n",
			   atomic64_read(&blk->max_gap_ns));
		seq_printf(m, "epoch_parked_requests %lld\n",
			   atomic64_read(&blk->parked_requests));
		seq_printf(m, "epoch_park_wait_ns %lld\n",
			   atomic64_read(&blk->park_wait_ns));
		seq_printf(m, "epoch_first_request_ns %llu\n",
			   (unsigned long long)READ_ONCE(blk->first_request_ns));
		seq_printf(m, "epoch_last_complete_ns %llu\n",
			   (unsigned long long)READ_ONCE(blk->last_complete_ns));
	}
	seq_printf(m, "epoch_inflight %d\n",
		   arb_ring ? atomic_read(&arb_ring->inflight) : 0);
	if (arb_active) {
		slot = idr_find(&arb_slots, (int)arb_active);
		if (slot) {
			seq_printf(m, "slot_active %s\n", slot->name);
			seq_printf(m, "slot_build %s\n",
				   slot->ops->build_id[0] ? slot->ops->build_id :
				   "unknown");
		}
	}
	/* Sealed epochs: kept as monotonic evidence across handovers. */
	for (rec = arb_epochs; rec < arb_epochs + ARB_EPOCH_HISTORY; rec++) {
		if (!rec->in_use || !rec->sealed)
			continue;
		seq_printf(m, "epoch_sealed epoch=%llu requests=%lld errors=%lld bytes_read=%lld bytes_written=%lld max_request_ns=%lld max_gap_ns=%lld parked=%lld park_wait_ns=%lld first_request_ns=%llu last_complete_ns=%llu\n",
			   (unsigned long long)rec->epoch,
			   atomic64_read(&rec->blk.requests),
			   atomic64_read(&rec->blk.errors),
			   atomic64_read(&rec->blk.bytes_read),
			   atomic64_read(&rec->blk.bytes_written),
			   atomic64_read(&rec->blk.max_request_ns),
			   atomic64_read(&rec->blk.max_gap_ns),
			   atomic64_read(&rec->blk.parked_requests),
			   atomic64_read(&rec->blk.park_wait_ns),
			   (unsigned long long)READ_ONCE(rec->blk.first_request_ns),
			   (unsigned long long)READ_ONCE(rec->blk.last_complete_ns));
	}
}

static int arb_status_show(struct seq_file *m, void *unused)
{
	struct arb_slot *slot;
	struct arb_handle *h;
	struct arb_blob *b;
	u64 epoch;
	int id, handled = 0, blobbed = 0;

	mutex_lock(&arb_lock);
	epoch = arb_epoch;
	seq_printf(m, "epoch %llu\n", (unsigned long long)epoch);
	seq_printf(m, "active %llu\n", (unsigned long long)arb_active);
	idr_for_each_entry(&arb_slots, slot, id)
		seq_printf(m, "slot %llu %s state=%u epoch=%llu abi=%u.%u ref=%d\n",
			   (unsigned long long)slot->id, slot->name,
			   slot->state, (unsigned long long)slot->epoch,
			   slot->ops->abi_major, slot->ops->abi_minor,
			   slot->mod_ref ? 1 : 0);
	idr_for_each_entry(&arb_handles, h, id)
		handled++;
	idr_for_each_entry(&arb_blobs, b, id)
		blobbed++;
	arb_epoch_show(m);
	mutex_unlock(&arb_lock);
	seq_printf(m, "handles %d blobs %d\n", handled, blobbed);
	seq_printf(m, "handover %llu phase=%u active=%d err=%d old=%llu new=%llu conns=%u bytes=%llu records=%llu park_ms=%llu export_ms=%llu import_ms=%llu ready_ms=%llu commit_ms=%llu epoch_before=%llu epoch_after=%llu abort_stage=%u abort_err=%d wd_timeouts=%u injected=%d\n",
		   (unsigned long long)arb_ho.id, arb_ho.phase,
		   arb_ho.active ? 1 : 0, arb_ho.err,
		   (unsigned long long)arb_ho.old_slot,
		   (unsigned long long)arb_ho.new_slot,
		   arb_ho.conns_adopted,
		   (unsigned long long)arb_ho.export_bytes,
		   (unsigned long long)arb_ho.export_records,
		   (unsigned long long)(READ_ONCE(arb_ho.t_park_ns) / NSEC_PER_MSEC),
		   (unsigned long long)arb_stage_ms(READ_ONCE(arb_ho.t_export_ns),
						    READ_ONCE(arb_ho.t_park_ns)),
		   (unsigned long long)arb_stage_ms(READ_ONCE(arb_ho.t_import_ns),
						    READ_ONCE(arb_ho.t_export_ns)),
		   (unsigned long long)arb_stage_ms(READ_ONCE(arb_ho.t_ready_ns),
						    READ_ONCE(arb_ho.t_import_ns)),
		   (unsigned long long)arb_stage_ms(READ_ONCE(arb_ho.t_commit_ns),
						    READ_ONCE(arb_ho.t_ready_ns)),
		   (unsigned long long)arb_ho.epoch_before,
		   (unsigned long long)arb_ho.epoch_after,
		   arb_ho.abort_stage, arb_ho.err, arb_ho.wd_timeouts,
		   arb_ho.inject_fired ? 1 : 0);
	return 0;
}

static int arb_status_open(struct inode *inode, struct file *file)
{
	return single_open(file, arb_status_show, NULL);
}

static const struct proc_ops arb_status_proc_ops = {
	.proc_open = arb_status_open,
	.proc_read = seq_read,
	.proc_lseek = seq_lseek,
	.proc_release = single_release,
};

/* A13 H10 request sample dump (test/evidence surface, test_hooks only).
 * Streamed via indexed seq_operations so a 65,536-entry ring (~6.2 MiB) never
 * requires a multi-MiB single_open kvmalloc buffer.  pos == 0 prints the
 * summary header; pos == 1..=capacity visits ring->samples[pos - 1]. */
static void *arb_requests_seq_start(struct seq_file *m, loff_t *pos)
{
	struct dtfs_req_ring *ring = arb_ring;

	if (!ring) {
		if (*pos == 0)
			return SEQ_START_TOKEN;
		return NULL;
	}
	if (*pos == 0)
		return SEQ_START_TOKEN;
	if (*pos <= (loff_t)ring->capacity)
		return &ring->samples[*pos - 1];
	return NULL;
}

static void *arb_requests_seq_next(struct seq_file *m, void *v, loff_t *pos)
{
	struct dtfs_req_ring *ring = arb_ring;

	(*pos)++;
	if (!ring || *pos > (loff_t)ring->capacity)
		return NULL;
	return &ring->samples[*pos - 1];
}

static void arb_requests_seq_stop(struct seq_file *m, void *v)
{
}

static int arb_requests_seq_show(struct seq_file *m, void *v)
{
	struct dtfs_req_ring *ring = arb_ring;
	struct dtfs_req_sample *s;
	u64 seq, seq2, epoch, rid, mount, dur, complete;
	u32 opcode;
	s32 err;

	if (v == SEQ_START_TOKEN) {
		if (!ring) {
			seq_puts(m, "sampling off\n");
			return 0;
		}
		seq_printf(m, "capacity %u head %llu inflight %d\n",
			   ring->capacity,
			   (unsigned long long)atomic64_read(&ring->head),
			   atomic_read(&ring->inflight));
		return 0;
	}
	s = v;
	seq = READ_ONCE(s->seq);
	if (!seq)
		return 0;
	/* Pair with writer's smp_wmb() before reading ring sample payload. */
	smp_rmb();
	epoch = READ_ONCE(s->epoch);
	rid = READ_ONCE(s->request_id);
	mount = READ_ONCE(s->mount_id);
	dur = READ_ONCE(s->dur_ns);
	complete = READ_ONCE(s->complete_ns);
	opcode = READ_ONCE(s->opcode);
	err = READ_ONCE(s->result_errno);
	/* Order sample field reads before re-checking seq consistency. */
	smp_rmb();
	seq2 = READ_ONCE(s->seq);
	if (seq != seq2)
		return 0;
	seq_printf(m, "sample %llu epoch=%llu op=%u req=%llu mount=%llu errno=%d dur_ns=%llu complete_ns=%llu\n",
		   (unsigned long long)seq,
		   (unsigned long long)epoch, opcode,
		   (unsigned long long)rid,
		   (unsigned long long)mount, err,
		   (unsigned long long)dur,
		   (unsigned long long)complete);
	return 0;
}

static const struct seq_operations arb_requests_seq_ops = {
	.start = arb_requests_seq_start,
	.next = arb_requests_seq_next,
	.stop = arb_requests_seq_stop,
	.show = arb_requests_seq_show,
};

static int arb_requests_open(struct inode *inode, struct file *file)
{
	return seq_open(file, &arb_requests_seq_ops);
}

static const struct proc_ops arb_requests_proc_ops = {
	.proc_open = arb_requests_open,
	.proc_read = seq_read,
	.proc_lseek = seq_lseek,
	.proc_release = seq_release,
};

static ssize_t arb_handover_write(struct file *file, const char __user *ubuf,
				  size_t len, loff_t *off)
{
	int ret;

	ret = arb_handover_run();
	if (ret)
		return ret;
	return (ssize_t)len;
}

static const struct proc_ops arb_handover_proc_ops = {
	.proc_write = arb_handover_write,
};

static ssize_t arb_shutdown_write(struct file *file, const char __user *ubuf,
				  size_t len, loff_t *off)
{
	int ret = arb_shutdown_run();

	if (ret)
		return ret;
	return (ssize_t)len;
}

static const struct proc_ops arb_shutdown_proc_ops = {
	.proc_write = arb_shutdown_write,
};

static struct proc_dir_entry *arb_proc_dir;

/* ------------------------------------------------------------ lifecycle */

static int __init dtfs_srv_arbiter_init(void)
{
	dtfs_srv_abi_build_asserts();
	arb_cfg_init();
	arb_ring_init();
	arb_proc_dir = proc_mkdir("dtfs-srv-arbiter", NULL);
	if (arb_proc_dir) {
		proc_create("status", 0444, arb_proc_dir, &arb_status_proc_ops);
		if (arb_test_hooks) {
			proc_create("handover", 0200, arb_proc_dir,
				    &arb_handover_proc_ops);
			proc_create("shutdown", 0200, arb_proc_dir,
				    &arb_shutdown_proc_ops);
			proc_create("requests", 0400, arb_proc_dir,
				    &arb_requests_proc_ops);
		}
	}
	pr_info("dtfs_srv_arbiter: loaded (abi %u.%u test_hooks=%d)\n",
		DTFS_SRV_ABI_MAJOR, DTFS_SRV_ABI_MINOR,
		arb_test_hooks ? 1 : 0);
	return 0;
}

static void __exit dtfs_srv_arbiter_exit(void)
{
	struct arb_slot *slot;
	struct arb_handle *h;
	struct arb_blob *b;
	int id;

	/* rmmod of the arbiter is EBUSY while any slot holds a reference on
	 * dtfs_core_ops_v1 (every registered slot does), and a committed
	 * handover resolves handle ownership before a slot may unregister,
	 * so these tables are empty in practice.  Run them down defensively
	 * without touching OS objects: a slot that unloaded already released
	 * or handed over everything it published. */
	mutex_lock(&arb_lock);
	idr_for_each_entry(&arb_slots, slot, id) {
		if (slot->mod_ref) {
			slot->mod_ref = false;
			module_put(slot->owner);
		}
		kfree(slot);
		idr_remove(&arb_slots, id);
	}
	idr_for_each_entry(&arb_handles, h, id) {
		idr_remove(&arb_handles, id);
		kfree(h);
	}
	idr_for_each_entry(&arb_blobs, b, id) {
		idr_remove(&arb_blobs, id);
		kvfree(b->data);
		kfree(b);
	}
	mutex_unlock(&arb_lock);
	idr_destroy(&arb_slots);
	idr_destroy(&arb_handles);
	idr_destroy(&arb_blobs);
	arb_epoch_cur = NULL;
	arb_ring_exit();
	if (arb_proc_dir) {
		proc_remove(arb_proc_dir);
		arb_proc_dir = NULL;
	}
	pr_info("dtfs_srv_arbiter: unloaded\n");
}

module_init(dtfs_srv_arbiter_init);
module_exit(dtfs_srv_arbiter_exit);

MODULE_LICENSE("GPL");
MODULE_VERSION("0.2.1");
MODULE_DESCRIPTION("DTFS hot-upgrade arbiter (A13): slot registry, handle/blob tables, handover executor");
