// SPDX-License-Identifier: GPL-2.0-only
/*
 * DTFS kernel export stream (M5 K1): the stable metadata view and pending
 * content references consumed by the Rust control plane for BOS
 * checkpointing.  Layout and consistency model: dtfs_srv_export.h and
 * doc/design/srv-kernel-bos-export.md.
 *
 * State model
 * -----------
 * Mutations call dts_export_mark(ino) (or dts_export_tombstone() when an
 * inode leaves the table).  mark() may run with ns_lock held and only takes
 * the exporter's own spinlock; an inode is queued at most once through its
 * export_dirty bit.  The reader (one checkpoint reader at a time) drains the
 * queue: for each inode it emits the absolute NODE record, then the inode's
 * complete DIRENT_ADD set (directories) or EXTENT set (regular files), then
 * clears the dirty bit and re-queues when the inode generation moved under
 * the capture (capture-then-recheck).  A CUT record forms only when the
 * queue, the tombstone ring and the snapshot battery are all empty, so every
 * record up to the CUT describes one generation.
 *
 * Retention
 * ---------
 * Applied groups are retained until the reader acks them (IOC_EXPORT_ACK);
 * a checkpoint request whose cursor is outside [oldest_retained, next_seq]
 * gets -ENODATA and must re-baseline.  Queue overflow, tombstone-ring
 * overflow or an abandoned mid-inode generation all degrade to "baseline
 * required" (bounded memory, never silent loss).
 *
 * Content
 * -------
 * EXTENT records carry SHA-256 digests and a PENDING flag while the digest
 * is not in the durable-ack set.  IOC_CHUNK_READ stages one chunk read (the
 * chunk reference lives only for that read: the exporter never pins
 * content); IOC_CHUNK_ACK records durability.  Non-SHA-256 chunk identities
 * disable the export capability entirely (fail closed).
 */
#include <linux/crc32.h>
#include <linux/kernel.h>
#include <linux/ktime.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/spinlock.h>
#include <linux/slab.h>
#include <asm/unaligned.h>

#include "dtfs_srv.h"
#include "dtfs_srv_chunk.h"
#include "dtfs_srv_control.h"
#include "dtfs_srv_export.h"
#include "dtfs_srv_state.h"
#include "dtfs_srv_tree.h"

/* Bounded dirty-queue entries (the design budget is 64 Ki x 8 B); the vm
 * gate shrinks it through the module parameter to exercise the overflow. */
static unsigned int dts_export_queue_entries = 65536;
module_param_named(export_queue_entries, dts_export_queue_entries, uint, 0444);
MODULE_PARM_DESC(export_queue_entries,
		 "export dirty-inode queue capacity (default 65536; overflow -> baseline_required)");

static unsigned int dts_export_tomb_entries = 16384;
module_param_named(export_tombstone_entries, dts_export_tomb_entries, uint, 0444);
MODULE_PARM_DESC(export_tombstone_entries,
		 "export tombstone ring capacity (default 16384; overflow -> baseline_required)");

/* Durable-digest set: SHA-256 digests of content objects the control plane
 * confirmed durable.  False negatives only cause a retransmit (content PUT
 * is idempotent); eviction is round-robin.  The design's 1 Mi target is a
 * production-budget item; K1 defaults to 64 Ki entries (~3.5 MiB). */
static unsigned int dts_export_durable_max = 65536;
module_param_named(export_durable_max, dts_export_durable_max, uint, 0444);
MODULE_PARM_DESC(export_durable_max,
		 "durable content-digest set capacity (default 65536 entries)");

static unsigned int dts_export_content_max = 8;
module_param_named(export_content_inflight_max, dts_export_content_max, uint, 0444);
MODULE_PARM_DESC(export_content_inflight_max,
		 "max in-flight content reads (default 8)");

/* Control-plane-supplied export epoch id (design §1.3: delivered through the
 * startup parameter / activation epoch).  0 = derive a per-load id; the
 * managed slot's start()/activate() epoch overrides this value, and an H2
 * state import always wins so a handover successor keeps the lineage. */
static unsigned long long dts_export_epoch_cfg;
module_param_named(export_epoch, dts_export_epoch_cfg, ullong, 0444);
MODULE_PARM_DESC(export_epoch,
		 "kernel export epoch id delivered at load time (0 = derive; managed slots use the arbiter activation epoch)");

struct dts_export_tomb {
	u64 ino;
	u64 generation;
};

struct dts_export_pending {
	u64 seq;	/* last seq of the retained record group */
};

struct dts_export_dur_entry {
	struct hlist_node node;
	u8 digest[32];
	bool used;
};

#define DTS_EXPORT_DUR_BUCKETS 4096U
#define DTS_EXPORT_PIN_CAP 2048U

struct dts_export_pin {
	u64 cid;
	u8 digest[32];
	bool used;
};

struct dts_export_state {
	spinlock_t lock;		/* queue/rings/cursors/reader slot */
	u32 qcap, qhead, qtail, qlen;
	u64 *queue;
	u32 pcap, phead, ptail, plen;
	struct dts_export_pending *pending;
	u64 next_seq;
	u64 oldest_retained;
	u32 tcap, thead, ttail, tlen;
	struct dts_export_tomb *tomb;
	bool baseline_required;
	bool snap_dirty;
	struct dts_export_reader *reader;
	u64 export_epoch;	/* KEP lineage id (EPOCH.aux) */
	bool epoch_from_import;	/* H2 restore owns the id; never override */

	/* durable digest set */
	struct mutex dur_lock;
	struct hlist_head dur_buckets[DTS_EXPORT_DUR_BUCKETS];
	struct dts_export_dur_entry *dur_entries;
	u32 dur_max, dur_used, dur_cursor;

	/* bounded retention ring for PENDING extent chunks */
	struct mutex pin_lock;
	bool pin_suppressed;
	u32 pin_cursor;
	struct dts_export_pin *pins;
};

static struct dts_export_state dts_exp;
static bool dts_export_ready;

bool dts_export_capable(void)
{
	/* Fail closed on a non-SHA-256 chunk identity: an 8-byte fingerprint
	 * is not a durable object name. */
	return dts_export_ready && dts_chunk_sha256_ready();
}

u64 dts_export_queue_depth(void)
{
	return READ_ONCE(dts_exp.qlen);
}

u64 dts_export_epoch(void)
{
	return READ_ONCE(dts_exp.export_epoch);
}

u64 dts_export_seq(void)
{
	return READ_ONCE(dts_exp.next_seq);
}

/* Establish the exporter lineage id from a control-plane activation epoch.
 * An id restored from the H2 state stream is authoritative and never
 * overwritten; otherwise the latest activation wins (the arbiter assigns a
 * new epoch per activation, and a successor that imported no exporter state
 * -- an old-source handover -- must not keep the load-time fallback). */
void dts_export_set_epoch(u64 epoch)
{
	unsigned long irq;

	if (!dts_export_ready || !epoch)
		return;
	spin_lock_irqsave(&dts_exp.lock, irq);
	if (!dts_exp.epoch_from_import)
		dts_exp.export_epoch = epoch;
	spin_unlock_irqrestore(&dts_exp.lock, irq);
}

/* ---------------- mutation notifiers ---------------- */

void dts_export_mark(struct dts_inode *inode)
{
	unsigned long flags;

	/* An inode that has no number yet is not in the table and cannot be
	 * exported; the creator re-marks it once the ino is assigned (the
	 * snapshot copy constructor copies xattrs before numbering). */
	if (!dts_export_ready || !inode || !inode->ino)
		return;
	spin_lock_irqsave(&dts_exp.lock, flags);
	if (inode->export_dirty)
		goto out;
	inode->export_dirty = true;
	if (dts_exp.qlen == dts_exp.qcap) {
		/* Bounded memory: drop the queue and fall back to a baseline. */
		atomic64_inc(&dtfs_srv.stats.export_queue_drops);
		dts_exp.qhead = dts_exp.qtail = dts_exp.qlen = 0;
		dts_exp.baseline_required = true;
		atomic64_inc(&dtfs_srv.stats.export_baseline_required);
		goto out;
	}
	dts_exp.queue[dts_exp.qtail] = inode->ino;
	dts_exp.qtail = (dts_exp.qtail + 1) % dts_exp.qcap;
	dts_exp.qlen++;
out:
	spin_unlock_irqrestore(&dts_exp.lock, flags);
}

void dts_export_tombstone(u64 ino, u64 generation)
{
	unsigned long flags;

	if (!dts_export_ready || !ino)
		return;
	spin_lock_irqsave(&dts_exp.lock, flags);
	if (dts_exp.tlen == dts_exp.tcap) {
		atomic64_inc(&dtfs_srv.stats.export_queue_drops);
		dts_exp.thead = dts_exp.ttail = dts_exp.tlen = 0;
		dts_exp.baseline_required = true;
		atomic64_inc(&dtfs_srv.stats.export_baseline_required);
	} else {
		dts_exp.tomb[dts_exp.ttail].ino = ino;
		dts_exp.tomb[dts_exp.ttail].generation = generation;
		dts_exp.ttail = (dts_exp.ttail + 1) % dts_exp.tcap;
		dts_exp.tlen++;
	}
	spin_unlock_irqrestore(&dts_exp.lock, flags);
}

void dts_export_note_snapshot(void)
{
	unsigned long flags;

	if (!dts_export_ready)
		return;
	spin_lock_irqsave(&dts_exp.lock, flags);
	dts_exp.snap_dirty = true;
	spin_unlock_irqrestore(&dts_exp.lock, flags);
}

/* ---------------- durable digest set ---------------- */

static u32 dts_export_dur_hash(const u8 *digest)
{
	u32 h = 2166136261U;
	int i;

	for (i = 0; i < 32; i++)
		h = (h ^ digest[i]) * 16777619U;
	return h % DTS_EXPORT_DUR_BUCKETS;
}

static bool dts_export_durable_find_locked(const u8 *digest)
{
	struct dts_export_dur_entry *e;

	hlist_for_each_entry(e, &dts_exp.dur_buckets[dts_export_dur_hash(digest)],
			     node)
		if (!memcmp(e->digest, digest, 32))
			return true;
	return false;
}

static bool dts_export_durable_find(const u8 *digest)
{
	bool found;

	mutex_lock(&dts_exp.dur_lock);
	found = dts_export_durable_find_locked(digest);
	mutex_unlock(&dts_exp.dur_lock);
	return found;
}

static void dts_export_durable_add_locked(const u8 *digest, bool *evicted)
{
	struct dts_export_dur_entry *e;
	u32 scanned;

	*evicted = false;
	if (dts_export_durable_find_locked(digest))
		return;
	if (dts_exp.dur_used >= dts_exp.dur_max) {
		/* Round-robin eviction of the oldest slot still in use. */
		for (scanned = 0; scanned < dts_exp.dur_max; scanned++) {
			e = &dts_exp.dur_entries[dts_exp.dur_cursor];
			dts_exp.dur_cursor = (dts_exp.dur_cursor + 1) %
					     dts_exp.dur_max;
			if (e->used) {
				hlist_del(&e->node);
				e->used = false;
				dts_exp.dur_used--;
				*evicted = true;
				break;
			}
		}
	}
	for (e = NULL, scanned = 0; scanned < dts_exp.dur_max; scanned++) {
		u32 i = (dts_exp.dur_cursor + scanned) % dts_exp.dur_max;

		if (!dts_exp.dur_entries[i].used) {
			e = &dts_exp.dur_entries[i];
			dts_exp.dur_cursor = (i + 1) % dts_exp.dur_max;
			break;
		}
	}
	if (!e)
		return;
	memcpy(e->digest, digest, 32);
	e->used = true;
	hlist_add_head(&e->node, &dts_exp.dur_buckets[dts_export_dur_hash(digest)]);
	dts_exp.dur_used++;
}

static void dts_export_pin_add(u64 cid, const u8 *digest)
{
	u64 evict_cid = 0;
	u32 i, slot = DTS_EXPORT_PIN_CAP;

	if (!cid || !digest)
		return;
	mutex_lock(&dts_exp.pin_lock);
	if (!READ_ONCE(dts_export_ready) || dts_exp.pin_suppressed ||
	    !dts_exp.pins) {
		mutex_unlock(&dts_exp.pin_lock);
		dts_chunk_put(cid);
		return;
	}
	for (i = 0; i < DTS_EXPORT_PIN_CAP; i++) {
		if (dts_exp.pins[i].used && dts_exp.pins[i].cid == cid) {
			mutex_unlock(&dts_exp.pin_lock);
			dts_chunk_put(cid);
			return;
		}
	}
	for (i = 0; i < DTS_EXPORT_PIN_CAP; i++) {
		u32 idx = (dts_exp.pin_cursor + i) % DTS_EXPORT_PIN_CAP;

		if (!dts_exp.pins[idx].used) {
			slot = idx;
			dts_exp.pin_cursor = (idx + 1) % DTS_EXPORT_PIN_CAP;
			break;
		}
	}
	if (slot == DTS_EXPORT_PIN_CAP) {
		slot = dts_exp.pin_cursor;
		dts_exp.pin_cursor = (slot + 1) % DTS_EXPORT_PIN_CAP;
		evict_cid = dts_exp.pins[slot].cid;
	}
	dts_exp.pins[slot].cid = cid;
	memcpy(dts_exp.pins[slot].digest, digest, 32);
	dts_exp.pins[slot].used = true;
	mutex_unlock(&dts_exp.pin_lock);
	if (evict_cid)
		dts_chunk_put(evict_cid);
}

static void dts_export_pin_ack(const u8 *digest)
{
	u64 drop[8];
	u32 n, i;

	if (!digest)
		return;
	do {
		n = 0;
		mutex_lock(&dts_exp.pin_lock);
		if (dts_exp.pins) {
			for (i = 0; i < DTS_EXPORT_PIN_CAP &&
				    n < ARRAY_SIZE(drop); i++) {
				if (dts_exp.pins[i].used &&
				    !memcmp(dts_exp.pins[i].digest, digest,
					    32)) {
					drop[n++] = dts_exp.pins[i].cid;
					dts_exp.pins[i].cid = 0;
					dts_exp.pins[i].used = false;
				}
			}
		}
		mutex_unlock(&dts_exp.pin_lock);
		for (i = 0; i < n; i++)
			dts_chunk_put(drop[i]);
	} while (n == ARRAY_SIZE(drop));
}

static void dts_export_release_pins(void)
{
	u64 drop[32];
	u32 n, i;
	bool any = false;

	do {
		n = 0;
		mutex_lock(&dts_exp.pin_lock);
		if (dts_exp.pins) {
			for (i = 0; i < DTS_EXPORT_PIN_CAP &&
				    n < ARRAY_SIZE(drop); i++) {
				if (dts_exp.pins[i].used) {
					drop[n++] = dts_exp.pins[i].cid;
					dts_exp.pins[i].cid = 0;
					dts_exp.pins[i].used = false;
				}
			}
		}
		mutex_unlock(&dts_exp.pin_lock);
		for (i = 0; i < n; i++) {
			dts_chunk_put(drop[i]);
			any = true;
		}
	} while (n == ARRAY_SIZE(drop));
	if (any)
		dts_chunk_flush_deferred();
}

void dts_export_quiesce_pins(bool suppress)
{
	mutex_lock(&dts_exp.pin_lock);
	WRITE_ONCE(dts_exp.pin_suppressed, suppress);
	if (!suppress || !dts_exp.pins) {
		mutex_unlock(&dts_exp.pin_lock);
		return;
	}
	mutex_unlock(&dts_exp.pin_lock);
	dts_export_release_pins();
}

int dts_export_chunk_ack(const u8 *digest, int status)
{
	bool evicted = false;

	if (!dts_export_ready)
		return -ENODEV;
	if (!digest)
		return -EINVAL;
	if (status)
		return 0;	/* permanent failure: stays PENDING, counted by caller */
	mutex_lock(&dts_exp.dur_lock);
	dts_export_durable_add_locked(digest, &evicted);
	mutex_unlock(&dts_exp.dur_lock);
	dts_export_pin_ack(digest);
	if (evicted)
		atomic64_inc(&dtfs_srv.stats.export_durable_evictions);
	atomic64_inc(&dtfs_srv.stats.export_durable_acks);
	return 0;
}

/* ---------------- reader state ---------------- */

enum dts_export_phase {
	DTS_EXP_IDLE = 0,
	DTS_EXP_BASELINE,	/* EPOCH/scan records until BASELINE_END */
	DTS_EXP_SNAP,		/* registry battery (baseline or incremental) */
	DTS_EXP_DIRTY,		/* one queued inode's absolute record group */
};

struct dts_export_reader {
	bool active;
	bool claimed;		/* holds the single checkpoint-reader slot */
	enum dts_export_phase phase;
	u64 acked_seq;

	/* baseline */
	bool baseline_epoch_sent;
	bool baseline_pending_end;	/* battery done -> BASELINE_END */
	u64 scan_cursor;		/* last ino fully emitted */
	u64 scan_next_ino;
	u64 scan_inodes;

	/* current group */
	bool group_active;
	bool dirty_group;
	bool group_node_done;		/* NODE emitted; sub = entry/extent index */
	u64 cur_ino;
	u64 cur_gen;
	u64 sub;
	u64 group_last_seq;

	/* snapshot battery */
	u64 snap_cursor;
	bool snap_marker_sent;

	/* idle CUT suppression: emit one CUT after baseline or dirty drain,
	 * then return 0 (-EAGAIN) while idle instead of busy-spinning. */
	bool cut_pending;
	u64 last_cut_gen;

	/* staged content reads (bounded queue, IOC_CHUNK_READ -> read) */
	struct dts_export_content_req {
		u64 cid;
		u8 digest[32];
		u64 off;
		u32 len;
	} content[16];
	u32 content_count;
};

static u64 dts_export_ns_gen(void)
{
	return (u64)atomic64_read(&dtfs_srv.ns_gen);
}

/* Finalize a record: fill the frozen header around a body already written
 * at buf + DTFS_KEP_HDR_BYTES. */
static u32 dts_kep_finish(struct dts_export_reader *r, u8 *buf, u32 body_len,
			  u16 type, u32 flags, u64 ino, u64 aux)
{
	struct dtfs_kep_hdr *h = (struct dtfs_kep_hdr *)buf;
	unsigned long irq;
	u64 seq;

	spin_lock_irqsave(&dts_exp.lock, irq);
	seq = ++dts_exp.next_seq;
	spin_unlock_irqrestore(&dts_exp.lock, irq);
	h->type = cpu_to_be16(type);
	h->version = cpu_to_be16(DTFS_KEP_VERSION);
	h->flags = cpu_to_be32(flags);
	h->payload_len = cpu_to_be32(body_len);
	h->seq = cpu_to_be64(seq);
	h->generation = cpu_to_be64(dts_export_ns_gen());
	h->ino = cpu_to_be64(ino);
	h->aux = cpu_to_be64(aux);
	h->crc32 = cpu_to_be32(crc32_le(~0U, buf + DTFS_KEP_HDR_BYTES,
					body_len) ^ ~0U);
	h->reserved = 0;
	r->group_last_seq = seq;
	atomic64_inc(&dtfs_srv.stats.export_records);
	return DTFS_KEP_HDR_BYTES + body_len;
}

static int dts_kep_check_cap(u32 cap, u32 body_len)
{
	if (cap < DTFS_KEP_HDR_BYTES)
		return -EINVAL;
	if ((u64)DTFS_KEP_HDR_BYTES + body_len > cap)
		return -EMSGSIZE;
	if (body_len > DTFS_KEP_BODY_MAX)
		return -EMSGSIZE;
	return 0;
}

/* NODE body: fixed part, symlink target, then the xattr tail framed as
 * {be16 nlen, be16 vlen, name, value} per entry.  The entry name is carried
 * by the parent's DIRENT_ADD records (name_len = 0 in v1). */
static int dts_kep_node_body(struct dts_export_reader *r,
			     struct dts_inode *inode, u8 *body, u32 cap)
{
	struct dtfs_kep_node n;
	struct dts_xattr *xa;
	u32 at = sizeof(n);

	if (cap < sizeof(n))
		return -EMSGSIZE;
	memset(&n, 0, sizeof(n));
	mutex_lock(&inode->lock);
	n.kind = cpu_to_be32(inode->kind);
	n.mode = cpu_to_be32(inode->mode);
	n.uid = cpu_to_be32(inode->uid);
	n.gid = cpu_to_be32(inode->gid);
	n.nlink = cpu_to_be32(inode->nlink);
	n.rdev = cpu_to_be32(inode->rdev);
	n.parent = cpu_to_be64(inode->parent);
	n.size = cpu_to_be64(inode->size);
	n.trunc_watermark = cpu_to_be64(inode->trunc_watermark);
	n.atime_ns = cpu_to_be64(inode->atime_ns);
	n.mtime_ns = cpu_to_be64(inode->mtime_ns);
	n.ctime_ns = cpu_to_be64(inode->ctime_ns);
	n.generation = cpu_to_be64(inode->generation);
	n.snap_owned = cpu_to_be32(inode->snap_owned ? 1U : 0U);
	r->cur_gen = inode->generation;
	if (inode->kind == DTS_KIND_SYMLINK && inode->u.symlink.target) {
		if (at + inode->u.symlink.len > cap) {
			mutex_unlock(&inode->lock);
			return -EMSGSIZE;
		}
		n.target_len = cpu_to_be32(inode->u.symlink.len);
		memcpy(body + at, inode->u.symlink.target,
		       inode->u.symlink.len);
		at += inode->u.symlink.len;
	}
	list_for_each_entry(xa, &inode->xattrs, node) {
		if (xa->nlen > U16_MAX || xa->vlen > U16_MAX) {
			mutex_unlock(&inode->lock);
			return -E2BIG;
		}
		if (at + 4 + xa->nlen + xa->vlen > cap) {
			mutex_unlock(&inode->lock);
			return -EMSGSIZE;
		}
		put_unaligned_be16((u16)xa->nlen, body + at);
		put_unaligned_be16((u16)xa->vlen, body + at + 2);
		memcpy(body + at + 4, xa->data, xa->nlen);
		memcpy(body + at + 4 + xa->nlen, xa->data + xa->nlen,
		       xa->vlen);
		at += 4 + xa->nlen + xa->vlen;
		n.n_xattrs = cpu_to_be32(be32_to_cpu(n.n_xattrs) + 1);
	}
	mutex_unlock(&inode->lock);
	memcpy(body, &n, sizeof(n));
	return (int)at;
}

/* DIRENT_ADD body for entry @idx of @dir (name-sorted list): 0 on a record,
 * -ENOENT past the last entry. */
static int dts_kep_dirent_body(u64 dir_ino, u32 idx, u8 *body, u32 cap,
			       u32 *body_len)
{
	struct dtfs_kep_dirent d;
	struct dts_inode *dir;
	struct dts_dirent *de;
	u32 seen = 0, name_len = 0;
	bool found = false;

	dir = dts_inode_get(dir_ino);
	if (!dir)
		return -ENOENT;
	down_read(&dtfs_srv.ns_lock);
	list_for_each_entry(de, &dir->u.dir.entries, node) {
		if (seen++ != idx)
			continue;
		name_len = de->len;
		if (sizeof(d) + name_len > cap) {
			up_read(&dtfs_srv.ns_lock);
			dts_put(dir);
			return -EMSGSIZE;
		}
		memset(&d, 0, sizeof(d));
		d.child_ino = cpu_to_be64(de->ino);
		d.cookie = cpu_to_be64(de->cookie);
		d.dir_generation = cpu_to_be64(dir->generation);
		d.name_len = cpu_to_be32(name_len);
		memcpy(body, &d, sizeof(d));
		memcpy(body + sizeof(d), de->name, name_len);
		found = true;
		break;
	}
	up_read(&dtfs_srv.ns_lock);
	dts_put(dir);
	if (!found)
		return -ENOENT;
	*body_len = (u32)sizeof(d) + name_len;
	return 0;
}

/* EXTENT body for the first mapped extent at or after @idx of @inode.
 * Advances *next to the following extent index.  0 on a record,
 * -ENOENT past the last extent. */
static int dts_kep_extent_body(struct dts_inode *inode, u64 idx, u64 *next,
			       u64 *found_idx, u8 *body, u32 cap,
			       u32 *body_len, u32 *rec_flags)
{
	struct dtfs_kep_extent e;
	u64 index = idx, cid = 0, len = 0;
	u8 id[32];
	u32 id_len = 0;
	int ret;

	mutex_lock(&inode->lock);
	ret = dts_tree_extent_next(inode, &index, &cid, &len);
	if (ret) {
		mutex_unlock(&inode->lock);
		return ret;
	}
	*found_idx = index - 1;		/* the walk advanced past the found one */
	/* LAST flag: is another mapped extent still ahead? */
	{
		u64 probe = index, pcid = 0, plen = 0;

		if (dts_tree_extent_next(inode, &probe, &pcid, &plen) != 0)
			*rec_flags |= DTFS_KEP_F_LAST;
	}
	/* Fetch the identity before dropping inode->lock: the tree holds the
	 * chunk reference and the lock keeps a concurrent COW writer from
	 * replacing this extent under us.  Retain a bounded export pin while
	 * an active checkpoint reader is claimed so rapid overwrites before
	 * CUT/PUT cannot drop the chunk out from under content reads. */
	ret = dts_chunk_ident_get(cid, id, &id_len);
	{
		bool pinned = false;

		if (!ret && id_len == 32 &&
		    READ_ONCE(dts_exp.reader) != NULL &&
		    !READ_ONCE(dts_exp.pin_suppressed))
			pinned = (dts_chunk_retain(cid) == 0);
		mutex_unlock(&inode->lock);
		if (ret || id_len != 32) {
			if (pinned)
				dts_chunk_put(cid);
			return -EIO;	/* fail closed: not a SHA-256 identity */
		}
		memset(&e, 0, sizeof(e));
		e.cid = cpu_to_be64(cid);
		e.len = cpu_to_be64(len);
		memcpy(e.digest, id, 32);
		if (sizeof(e) > cap) {
			if (pinned)
				dts_chunk_put(cid);
			return -EMSGSIZE;
		}
		memcpy(body, &e, sizeof(e));
		if (dts_export_durable_find(id)) {
			*rec_flags &= ~DTFS_KEP_F_PENDING;
			if (pinned)
				dts_chunk_put(cid);
		} else {
			*rec_flags |= DTFS_KEP_F_PENDING;
			if (pinned)
				dts_export_pin_add(cid, id);
		}
	}
	*next = index;
	*body_len = sizeof(e);
	return 0;
}

/* Emit the next record of the current group.  Returns 1 when a record was
 * written, 0 when the group is exhausted, or a negative errno. */
static int dts_export_group_next(struct dts_export_reader *r,
				 struct dts_inode *inode, u8 *buf, u32 cap,
				 u32 *out_len, u32 ctx_flags)
{
	u32 flags = ctx_flags;
	u8 *body = buf + DTFS_KEP_HDR_BYTES;
	int ret;

	if (!r->group_node_done) {
		/* A10-C1 barrier: a group's EXTENT records are read from the tree
		 * at emission time, so buffered partial-granule writes must be
		 * COW'd into it first under inode->lock (both the baseline scan
		 * and the dirty incremental stream start groups here). */
		if (inode->kind == DTS_KIND_REG) {
			mutex_lock(&inode->lock);
			ret = dts_tree_flush_wbufs(inode);
			mutex_unlock(&inode->lock);
			if (ret)
				return ret;
		}
		ret = dts_kep_node_body(r, inode, body,
					cap - DTFS_KEP_HDR_BYTES);
		if (ret == -EMSGSIZE)
			return -E2BIG;
		if (ret < 0)
			return ret;
		r->group_node_done = true;
		r->sub = 0;
		*out_len = dts_kep_finish(r, buf, (u32)ret, DTFS_KEP_NODE,
					  flags, inode->ino, 0);
		return 1;
	}
	if (inode->kind == DTS_KIND_DIR) {
		u32 blen = 0;

		ret = dts_kep_dirent_body(inode->ino, (u32)r->sub, body,
					  cap - DTFS_KEP_HDR_BYTES, &blen);
		if (ret == -ENOENT) {
			r->sub = 0;
			return 0;
		}
		if (ret < 0)
			return ret;
		r->sub++;
		*out_len = dts_kep_finish(r, buf, blen, DTFS_KEP_DIRENT_ADD,
					  flags, inode->ino, 0);
		return 1;
	}
	if (inode->kind == DTS_KIND_REG) {
		u64 next = 0, found_idx = 0;
		u32 blen = 0;

		ret = dts_kep_extent_body(inode, r->sub, &next, &found_idx,
					  body, cap - DTFS_KEP_HDR_BYTES,
					  &blen, &flags);
		if (ret == -ENOENT) {
			r->sub = 0;
			return 0;
		}
		if (ret < 0)
			return ret;
		r->sub = next;
		*out_len = dts_kep_finish(r, buf, blen, DTFS_KEP_EXTENT,
					  flags, inode->ino, found_idx);
		return 1;
	}
	r->sub = 0;
	return 0;
}

/* ---------------- retention ---------------- */

static void dts_export_pending_add(u64 seq)
{
	unsigned long irq;

	spin_lock_irqsave(&dts_exp.lock, irq);
	if (dts_exp.plen == dts_exp.pcap) {
		/* Unresponsive reader: bounded retention degrades to baseline. */
		dts_exp.phead = dts_exp.ptail = dts_exp.plen = 0;
		dts_exp.baseline_required = true;
		atomic64_inc(&dtfs_srv.stats.export_baseline_required);
	} else {
		dts_exp.pending[dts_exp.ptail].seq = seq;
		dts_exp.ptail = (dts_exp.ptail + 1) % dts_exp.pcap;
		dts_exp.plen++;
	}
	dts_exp.oldest_retained = dts_exp.plen ?
		dts_exp.pending[dts_exp.phead].seq : dts_exp.next_seq;
	spin_unlock_irqrestore(&dts_exp.lock, irq);
}

int dts_export_ack(struct dts_export_reader *r, u64 seq)
{
	unsigned long irq;

	if (!READ_ONCE(dts_export_ready))
		return -ENODEV;
	if (!r || !r->active)
		return -EINVAL;
	if (seq > r->acked_seq)
		r->acked_seq = seq;
	spin_lock_irqsave(&dts_exp.lock, irq);
	if (!dts_export_ready || !dts_exp.pending || !dts_exp.pcap) {
		spin_unlock_irqrestore(&dts_exp.lock, irq);
		return -ENODEV;
	}
	while (dts_exp.plen && dts_exp.pending[dts_exp.phead].seq <= seq) {
		dts_exp.phead = (dts_exp.phead + 1) % dts_exp.pcap;
		dts_exp.plen--;
	}
	dts_exp.oldest_retained = dts_exp.plen ?
		dts_exp.pending[dts_exp.phead].seq : dts_exp.next_seq;
	spin_unlock_irqrestore(&dts_exp.lock, irq);
	return 0;
}

/* ---------------- baseline ---------------- */

static int dts_export_start_baseline(struct dts_export_reader *r)
{
	struct dts_inode *inode;
	unsigned long index = 0;
	unsigned long irq;

	/* The scan captures the whole namespace: earlier queue entries are
	 * redundant.  Clearing the dirty bits lets mutations racing the scan
	 * queue themselves again for the incremental phase. */
	down_read(&dtfs_srv.ns_lock);
	xa_for_each(&dtfs_srv.inodes, index, inode) {
		spin_lock_irqsave(&dts_exp.lock, irq);
		inode->export_dirty = false;
		spin_unlock_irqrestore(&dts_exp.lock, irq);
	}
	up_read(&dtfs_srv.ns_lock);
	spin_lock_irqsave(&dts_exp.lock, irq);
	dts_exp.qhead = dts_exp.qtail = dts_exp.qlen = 0;
	dts_exp.baseline_required = false;
	spin_unlock_irqrestore(&dts_exp.lock, irq);
	r->phase = DTS_EXP_BASELINE;
	r->baseline_epoch_sent = false;
	r->baseline_pending_end = false;
	r->scan_cursor = 0;
	r->scan_inodes = 0;
	r->group_active = false;
	r->dirty_group = false;
	r->sub = 0;
	return 0;
}

static int dts_export_baseline_next(struct dts_export_reader *r, u8 *buf,
				    u32 cap, u32 *out_len)
{
	struct dts_inode *inode;
	unsigned long index;
	int ret;

	if (!r->baseline_epoch_sent) {
		struct dtfs_kep_epoch e;
		u64 next_ino;

		down_read(&dtfs_srv.ns_lock);
		next_ino = dtfs_srv.next_ino;
		up_read(&dtfs_srv.ns_lock);
		memset(&e, 0, sizeof(e));
		e.basis = cpu_to_be32(DTFS_KEP_BASIS_FRESH);
		e.tree_gran = cpu_to_be32(dts_tree_gran());
		e.layout_epoch = cpu_to_be64(DTFS_KEP_LAYOUT_EPOCH);
		e.next_ino = cpu_to_be64(next_ino);
		ret = dts_kep_check_cap(cap, sizeof(e));
		if (ret)
			return ret;
		memcpy(buf + DTFS_KEP_HDR_BYTES, &e, sizeof(e));
		/* The kernel export epoch id rides in the frozen header's aux
		 * field (body layout unchanged for v1 consumers). */
		*out_len = dts_kep_finish(r, buf, sizeof(e), DTFS_KEP_EPOCH,
					  DTFS_KEP_F_BASELINE_CONTEXT, 0,
					  dts_export_epoch());
		r->scan_next_ino = next_ino;
		r->baseline_epoch_sent = true;
		return 1;
	}
	if (r->group_active) {
		inode = dts_inode_get(r->cur_ino);
		if (inode) {
			ret = dts_export_group_next(r, inode, buf, cap, out_len,
						    DTFS_KEP_F_BASELINE_CONTEXT);
			dts_put(inode);
			if (ret != 0) {
				if (ret < 0)
					return ret;
				return 1;
			}
		}
		r->group_active = false;
		r->scan_cursor = r->cur_ino;
	}
	/* Next inode, ascending. */
	down_read(&dtfs_srv.ns_lock);
	index = r->scan_cursor + 1;
	inode = xa_find(&dtfs_srv.inodes, &index, ULONG_MAX, XA_PRESENT);
	if (inode) {
		refcount_inc(&inode->refs);
		r->cur_ino = inode->ino;
	}
	up_read(&dtfs_srv.ns_lock);
	if (!inode)
		return 0;	/* scan complete; the caller closes the stream */
	dts_put(inode);
	r->group_active = true;
	r->group_node_done = false;
	r->sub = 0;
	r->scan_inodes++;
	return dts_export_baseline_next(r, buf, cap, out_len);
}

static int dts_export_baseline_end(struct dts_export_reader *r, u8 *buf,
				   u32 cap, u32 *out_len)
{
	struct dtfs_kep_baseline_end e;
	int ret;

	/* Emit the real allocator cursor at the end of the scan: every inode
	 * the baseline (or a concurrent mutation) allocated is below it, so a
	 * consumer's next_ino is always ahead of the mirrored namespace. */
	down_read(&dtfs_srv.ns_lock);
	r->scan_next_ino = dtfs_srv.next_ino;
	up_read(&dtfs_srv.ns_lock);
	memset(&e, 0, sizeof(e));
	e.generation = cpu_to_be64(dts_export_ns_gen());
	e.next_ino = cpu_to_be64(r->scan_next_ino);
	e.inodes = cpu_to_be64(r->scan_inodes);
	ret = dts_kep_check_cap(cap, sizeof(e));
	if (ret)
		return ret;
	memcpy(buf + DTFS_KEP_HDR_BYTES, &e, sizeof(e));
	*out_len = dts_kep_finish(r, buf, sizeof(e), DTFS_KEP_BASELINE_END,
				  DTFS_KEP_F_BASELINE_CONTEXT, 0, 0);
	r->baseline_epoch_sent = false;
	r->baseline_pending_end = false;
	r->cut_pending = true;
	r->phase = DTS_EXP_IDLE;
	return 1;
}

/* ---------------- snapshot battery ---------------- */

/* Returns 1 on a record, 0 when the battery is exhausted. */
static int dts_export_snap_next(struct dts_export_reader *r, u8 *buf,
				u32 cap, u32 *out_len)
{
	struct dts_snap_export s;
	struct dtfs_kep_snap e;
	int ret;

	if (!r->snap_marker_sent) {
		/* Battery marker: distinguishes an empty registry from "no
		 * registry records in this window". */
		memset(&e, 0, sizeof(e));
		e.op = cpu_to_be32(DTFS_KEP_SNAP_MARK);
		ret = dts_kep_check_cap(cap, sizeof(e));
		if (ret)
			return ret;
		memcpy(buf + DTFS_KEP_HDR_BYTES, &e, sizeof(e));
		*out_len = dts_kep_finish(r, buf, sizeof(e), DTFS_KEP_SNAP,
					  DTFS_KEP_F_SNAP_REGISTRY, 0, 0);
		r->snap_marker_sent = true;
		return 1;
	}
	ret = dts_snap_export_next(&r->snap_cursor, &s);
	if (ret)
		return 0;
	if ((u64)DTFS_KEP_HDR_BYTES + sizeof(e) + s.name_len > cap)
		return -EMSGSIZE;
	memset(&e, 0, sizeof(e));
	e.op = cpu_to_be32(DTFS_KEP_SNAP_CREATE);
	e.uid = cpu_to_be32(s.uid);
	e.root_ino = cpu_to_be64(s.root_ino);
	e.created_ns = cpu_to_be64(s.created_ns);
	e.inodes = cpu_to_be64(s.inodes);
	e.name_len = cpu_to_be32(s.name_len);
	memcpy(buf + DTFS_KEP_HDR_BYTES, &e, sizeof(e));
	memcpy(buf + DTFS_KEP_HDR_BYTES + sizeof(e), s.name, s.name_len);
	*out_len = dts_kep_finish(r, buf, sizeof(e) + s.name_len,
				  DTFS_KEP_SNAP, DTFS_KEP_F_SNAP_REGISTRY,
				  0, 0);
	return 1;
}

/* ---------------- dirty groups ---------------- */

static void dts_export_group_done(struct dts_export_reader *r,
				  struct dts_inode *inode)
{
	unsigned long irq;
	u64 gen_now;

	spin_lock_irqsave(&dts_exp.lock, irq);
	inode->export_dirty = false;
	spin_unlock_irqrestore(&dts_exp.lock, irq);
	mutex_lock(&inode->lock);
	gen_now = inode->generation;
	mutex_unlock(&inode->lock);
	if (gen_now != r->cur_gen)
		dts_export_mark(inode);
}

/* Pop the next unit: a dirty inode (returns true with *ino set) or a
 * tombstone (*ino = 0, *tomb_ino set).  Returns false when both are empty. */
static bool dts_export_pop(u64 *ino, u64 *tomb_ino, u64 *tomb_gen)
{
	unsigned long irq;
	bool popped = false;

	spin_lock_irqsave(&dts_exp.lock, irq);
	if (dts_exp.qlen) {
		*ino = dts_exp.queue[dts_exp.qhead];
		dts_exp.qhead = (dts_exp.qhead + 1) % dts_exp.qcap;
		dts_exp.qlen--;
		popped = true;
	} else if (dts_exp.tlen) {
		*tomb_ino = dts_exp.tomb[dts_exp.thead].ino;
		*tomb_gen = dts_exp.tomb[dts_exp.thead].generation;
		dts_exp.thead = (dts_exp.thead + 1) % dts_exp.tcap;
		dts_exp.tlen--;
		popped = true;
	}
	spin_unlock_irqrestore(&dts_exp.lock, irq);
	return popped;
}

static int dts_export_emit_cut(struct dts_export_reader *r, u8 *buf, u32 cap,
			       u32 *out_len)
{
	struct dtfs_kep_cut e;
	int ret;

	memset(&e, 0, sizeof(e));
	e.generation = cpu_to_be64(dts_export_ns_gen());
	ret = dts_kep_check_cap(cap, sizeof(e));
	if (ret)
		return ret;
	memcpy(buf + DTFS_KEP_HDR_BYTES, &e, sizeof(e));
	*out_len = dts_kep_finish(r, buf, sizeof(e), DTFS_KEP_CUT, 0, 0, 0);
	return 1;
}

/* The incremental stream.  Returns 1 on a record, 0 when idle (nothing to
 * emit right now). */
static int dts_export_dirty_next(struct dts_export_reader *r, u8 *buf,
				 u32 cap, u32 *out_len)
{
	struct dts_inode *inode;
	u64 ino, tomb_ino, tomb_gen;
	unsigned long irq;
	bool snap;
	int ret;

again:
	ino = 0;
	tomb_ino = 0;
	tomb_gen = 0;
	if (!r->group_active) {
		if (!dts_export_pop(&ino, &tomb_ino, &tomb_gen)) {
			u64 gen;

			spin_lock_irqsave(&dts_exp.lock, irq);
			snap = dts_exp.snap_dirty;
			if (snap)
				dts_exp.snap_dirty = false;
			spin_unlock_irqrestore(&dts_exp.lock, irq);
			if (snap) {
				r->cut_pending = true;
				r->phase = DTS_EXP_SNAP;
				r->baseline_pending_end = false;
				r->snap_cursor = 0;
				r->snap_marker_sent = false;
				return dts_export_snap_next(r, buf, cap,
							    out_len);
			}
			gen = dts_export_ns_gen();
			if (!r->cut_pending && gen == r->last_cut_gen)
				return 0;
			r->cut_pending = false;
			r->last_cut_gen = gen;
			return dts_export_emit_cut(r, buf, cap, out_len);
		}
		r->cut_pending = true;
		if (!ino) {
			struct dtfs_kep_tombstone e;

			memset(&e, 0, sizeof(e));
			e.generation = cpu_to_be64(tomb_gen);
			ret = dts_kep_check_cap(cap, sizeof(e));
			if (ret)
				return ret;
			memcpy(buf + DTFS_KEP_HDR_BYTES, &e, sizeof(e));
			*out_len = dts_kep_finish(r, buf, sizeof(e),
						  DTFS_KEP_TOMBSTONE, 0,
						  tomb_ino, 0);
			dts_export_pending_add(r->group_last_seq);
			return 1;
		}
		inode = dts_inode_get(ino);
		if (!inode)
			goto again;	/* freed in between; tombstone covers it */
		r->cur_ino = ino;
		r->group_active = true;
		r->dirty_group = true;
		r->group_node_done = false;
		r->sub = 0;
		ret = dts_export_group_next(r, inode, buf, cap, out_len, 0);
		if (ret <= 0) {
			if (ret == 0) {
				dts_export_group_done(r, inode);
				r->group_active = false;
				dts_put(inode);
				goto again;
			}
			dts_put(inode);
			return ret;
		}
		dts_put(inode);
		return 1;
	}
	inode = dts_inode_get(r->cur_ino);
	if (!inode) {
		r->group_active = false;
		goto again;
	}
	ret = dts_export_group_next(r, inode, buf, cap, out_len, 0);
	if (ret == 0) {
		dts_export_group_done(r, inode);
		dts_export_pending_add(r->group_last_seq);
		r->group_active = false;
		dts_put(inode);
		goto again;
	}
	dts_put(inode);
	return ret < 0 ? ret : ret;
}

/* ---------------- public stream API ---------------- */

int dts_export_checkpoint(struct dts_export_reader *r, u64 generation,
			  u32 flags)
{
	unsigned long irq;
	bool need_baseline;

	if (!r || !r->active)
		return -EINVAL;
	if (!dts_export_capable())
		return -EOPNOTSUPP;
	if (flags & ~(DTFS_SRV_CHECKPOINT_RESUME | DTFS_SRV_CHECKPOINT_BASELINE |
		      DTFS_SRV_CHECKPOINT_WAIT))
		return -EINVAL;
	spin_lock_irqsave(&dts_exp.lock, irq);
	if (dts_exp.reader && dts_exp.reader != r) {
		spin_unlock_irqrestore(&dts_exp.lock, irq);
		return -EBUSY;
	}
	dts_exp.reader = r;
	r->claimed = true;
	need_baseline = (flags & DTFS_SRV_CHECKPOINT_BASELINE) ||
			generation == 0;
	if (!need_baseline &&
	    (dts_exp.baseline_required || generation != dts_exp.next_seq)) {
		/* A degraded stream (queue/tombstone overflow, abandoned group,
		 * an active checkpoint reader at handover time) can only be
		 * answered with a fresh baseline.  A resume is servable only at
		 * the caught-up cursor: the exporter does not retain emitted
		 * record bytes (bounded memory, design §1.5), so a cursor older
		 * than next_seq would silently skip records that were already
		 * produced and are gone from the queue -- including one carried
		 * across a handover from a previous module instance.  A cursor
		 * from the future is equally invalid. */
		atomic64_inc(&dtfs_srv.stats.export_cursor_expired);
		spin_unlock_irqrestore(&dts_exp.lock, irq);
		return -ENODATA;
	}
	spin_unlock_irqrestore(&dts_exp.lock, irq);
	r->acked_seq = generation;
	if (need_baseline)
		return dts_export_start_baseline(r);
	r->phase = DTS_EXP_IDLE;
	r->group_active = false;
	r->dirty_group = false;
	return 0;
}

int dts_export_next(struct dts_export_reader *r, u8 *buf, u32 cap,
		    u32 *out_len)
{
	unsigned long irq;
	bool required;
	int ret;

	if (!READ_ONCE(dts_export_ready))
		return -ENODEV;
	if (!r || !r->active || !out_len)
		return -EINVAL;
	*out_len = 0;
	if (cap < DTFS_KEP_HDR_BYTES)
		return -EINVAL;
	spin_lock_irqsave(&dts_exp.lock, irq);
	if (!dts_export_ready) {
		spin_unlock_irqrestore(&dts_exp.lock, irq);
		return -ENODEV;
	}
	required = dts_exp.baseline_required;
	spin_unlock_irqrestore(&dts_exp.lock, irq);
	if (required && r->phase != DTS_EXP_BASELINE)
		return -ENODATA;
	switch (r->phase) {
	case DTS_EXP_BASELINE:
		ret = dts_export_baseline_next(r, buf, cap, out_len);
		if (ret != 0)
			return ret;
		/* Scan finished: the snapshot registry battery closes it. */
		r->phase = DTS_EXP_SNAP;
		r->baseline_pending_end = true;
		r->snap_cursor = 0;
		r->snap_marker_sent = false;
		ret = dts_export_snap_next(r, buf, cap, out_len);
		if (ret != 0)
			return ret;
		return dts_export_baseline_end(r, buf, cap, out_len);
	case DTS_EXP_SNAP:
		ret = dts_export_snap_next(r, buf, cap, out_len);
		if (ret != 0)
			return ret;
		if (r->baseline_pending_end)
			return dts_export_baseline_end(r, buf, cap, out_len);
		r->phase = DTS_EXP_DIRTY;
		ret = dts_export_dirty_next(r, buf, cap, out_len);
		if (ret <= 0)
			r->phase = DTS_EXP_IDLE;
		return ret < 0 ? ret : ret;
	case DTS_EXP_DIRTY:
		ret = dts_export_dirty_next(r, buf, cap, out_len);
		if (ret <= 0)
			r->phase = DTS_EXP_IDLE;
		return ret < 0 ? ret : ret;
	case DTS_EXP_IDLE:
	default:
		r->phase = DTS_EXP_DIRTY;
		ret = dts_export_dirty_next(r, buf, cap, out_len);
		if (ret <= 0)
			r->phase = DTS_EXP_IDLE;
		return ret < 0 ? ret : ret;
	}
}

/* ---------------- content reads ---------------- */

int dts_export_chunk_read(struct dts_export_reader *r, u64 cid,
			  const u8 *digest, u64 offset, u32 len)
{
	struct dts_export_content_req *slot;
	u8 id[32];
	u32 id_len = 0;
	u64 size;
	int ret;

	if (!READ_ONCE(dts_export_ready))
		return -ENODEV;
	if (!r || !r->active || !digest)
		return -EINVAL;
	if (r->content_count >= min_t(u32, dts_export_content_max,
				      ARRAY_SIZE(r->content)))
		return -EBUSY;
	if (atomic_read(&dtfs_srv.stats.export_content_inflight) >=
	    (int)dts_export_content_max)
		return -EBUSY;
	if (!cid || !len || len > DTFS_MAX_PAYLOAD)
		return -EINVAL;
	ret = dts_chunk_ident_get(cid, id, &id_len);
	if (ret) {
		atomic64_inc(&dtfs_srv.stats.export_content_missing);
		return -ENODATA;
	}
	if (id_len != 32 || memcmp(id, digest, 32))
		return -EBADF;	/* digest does not name these bytes */
	size = dts_chunk_size(cid);
	if (offset > size || (u64)len > size - offset)
		return -ERANGE;
	slot = &r->content[r->content_count++];
	slot->cid = cid;
	memcpy(slot->digest, digest, 32);
	slot->off = offset;
	slot->len = len;
	atomic_inc(&dtfs_srv.stats.export_content_inflight);
	return 0;
}

int dts_export_content_next(struct dts_export_reader *r, u8 *buf, u32 cap,
			    u32 *out_len)
{
	struct dts_export_content_req *req;
	u32 got = 0, i;
	int ret;

	if (!READ_ONCE(dts_export_ready))
		return -ENODEV;
	if (!r || !r->active || !out_len)
		return -EINVAL;
	*out_len = 0;
	if (!r->content_count)
		return 0;
	req = &r->content[0];
	if (cap < req->len)
		return -EMSGSIZE;
	ret = dts_chunk_read(req->cid, req->off, req->len, buf, &got);
	for (i = 1; i < r->content_count; i++)
		r->content[i - 1] = r->content[i];
	r->content_count--;
	atomic_dec(&dtfs_srv.stats.export_content_inflight);
	if (ret) {
		atomic64_inc(&dtfs_srv.stats.export_content_missing);
		return -ENODATA;
	}
	*out_len = got;
	atomic64_inc(&dtfs_srv.stats.export_content_reads);
	atomic64_add(got, &dtfs_srv.stats.export_content_bytes);
	return 1;
}

/* ---------------- A13 handover state transfer ---------------- */

void dts_export_state_view(struct dtfs_srv_export_state_view *out)
{
	unsigned long irq;

	if (!out)
		return;
	memset(out, 0, sizeof(*out));
	if (!READ_ONCE(dts_export_ready))
		return;
	spin_lock_irqsave(&dts_exp.lock, irq);
	if (!READ_ONCE(dts_export_ready)) {
		spin_unlock_irqrestore(&dts_exp.lock, irq);
		return;
	}
	out->epoch = dts_exp.export_epoch;
	out->next_seq = dts_exp.next_seq;
	out->oldest_retained = dts_exp.oldest_retained;
	out->queue_len = dts_exp.qlen;
	out->tomb_len = dts_exp.tlen;
	out->baseline_required = dts_exp.baseline_required ? 1U : 0U;
	out->snap_dirty = dts_exp.snap_dirty ? 1U : 0U;
	spin_unlock_irqrestore(&dts_exp.lock, irq);
	mutex_lock(&dts_exp.dur_lock);
	if (READ_ONCE(dts_export_ready))
		out->durable_used = dts_exp.dur_used;
	mutex_unlock(&dts_exp.dur_lock);
	out->content_inflight =
		(u64)atomic_read(&dtfs_srv.stats.export_content_inflight);
	out->layout_epoch = (u32)DTFS_KEP_LAYOUT_EPOCH;
	out->reserved = 0;
}

int dts_export_state_snapshot(void **out_buf, u32 *out_len)
{
	struct dts_state_exporter *h;
	u8 *buf;
	u32 qn, tn, pn, dn, i, got;
	size_t total;
	unsigned long irq;
	int tries;
	bool degraded;

	if (!out_buf || !out_len)
		return -EINVAL;
	if (!dts_export_ready)
		return -ENODEV;
	*out_buf = NULL;
	*out_len = 0;
	/* Capture in two passes (sizes, then contents) with a bounded retry:
	 * a handover runs parked, so only a concurrently attached checkpoint
	 * reader can move state, and its presence degrades the record. */
	for (tries = 0; tries < 3; tries++) {
		spin_lock_irqsave(&dts_exp.lock, irq);
		degraded = dts_exp.reader != NULL;
		qn = degraded ? 0 : dts_exp.qlen;
		tn = degraded ? 0 : dts_exp.tlen;
		pn = degraded ? 0 : dts_exp.plen;
		spin_unlock_irqrestore(&dts_exp.lock, irq);
		mutex_lock(&dts_exp.dur_lock);
		dn = degraded ? 0 :
			min_t(u32, dts_exp.dur_used,
			      DTS_STATE_EXPORT_DURABLE_MAX);
		mutex_unlock(&dts_exp.dur_lock);
		total = sizeof(*h) + (size_t)qn * sizeof(u64) +
			(size_t)tn * sizeof(struct dts_state_export_tomb) +
			(size_t)pn * sizeof(u64) + (size_t)dn * 32;
		if (total > DTS_STATE_REC_MAX)
			return -E2BIG;
		buf = kvzalloc(total, GFP_KERNEL | __GFP_NOWARN);
		if (!buf)
			return -ENOMEM;
		h = (struct dts_state_exporter *)buf;
		spin_lock_irqsave(&dts_exp.lock, irq);
		if ((dts_exp.reader != NULL) != degraded ||
		    (!degraded && (dts_exp.qlen != qn ||
				   dts_exp.tlen != tn ||
				   dts_exp.plen != pn))) {
			spin_unlock_irqrestore(&dts_exp.lock, irq);
			kvfree(buf);
			continue;	/* state moved: bounded retry */
		}
		h->epoch = dts_exp.export_epoch;
		h->qcap = dts_exp.qcap;
		h->tcap = dts_exp.tcap;
		h->pcap = dts_exp.pcap;
		h->reserved = 0;
		if (degraded) {
			/* An attached reader may be mid-group: its emitted
			 * bytes are not representable.  Keep the lineage id
			 * AND the monotonic next_seq watermark so the
			 * successor's re-baseline continues above every seq
			 * already emitted under this lineage. */
			h->next_seq = dts_exp.next_seq;
			h->oldest_retained = dts_exp.next_seq;
			h->flags = DTS_STATE_EXPORT_F_BASELINE_REQUIRED;
			spin_unlock_irqrestore(&dts_exp.lock, irq);
			*out_buf = buf;
			*out_len = sizeof(*h);
			return 0;
		}
		h->next_seq = dts_exp.next_seq;
		h->oldest_retained = dts_exp.oldest_retained;
		h->flags = (dts_exp.baseline_required ?
			    DTS_STATE_EXPORT_F_BASELINE_REQUIRED : 0) |
			   (dts_exp.snap_dirty ?
			    DTS_STATE_EXPORT_F_SNAP_DIRTY : 0);
		h->queue_len = qn;
		h->tomb_len = tn;
		h->pending_len = pn;
		{
			u8 *p = buf + sizeof(*h);

			for (i = 0; i < qn; i++) {
				u64 ino = dts_exp.queue[(dts_exp.qhead + i) %
							dts_exp.qcap];

				memcpy(p, &ino, sizeof(ino));
				p += sizeof(ino);
			}
			for (i = 0; i < tn; i++) {
				struct dts_export_tomb *t =
					&dts_exp.tomb[(dts_exp.thead + i) %
						      dts_exp.tcap];

				memcpy(p, t, sizeof(*t));
				p += sizeof(*t);
			}
			for (i = 0; i < pn; i++) {
				u64 seq = dts_exp.pending[(dts_exp.phead + i) %
							  dts_exp.pcap].seq;

				memcpy(p, &seq, sizeof(seq));
				p += sizeof(seq);
			}
		}
		spin_unlock_irqrestore(&dts_exp.lock, irq);
		/* Durable set tail: a subset is safe (false negatives only
		 * cause idempotent re-uploads), so clamp to the allocation. */
		{
			u8 *p = buf + sizeof(*h) + (size_t)qn * sizeof(u64) +
				(size_t)tn *
					sizeof(struct dts_state_export_tomb) +
				(size_t)pn * sizeof(u64);

			got = 0;
			mutex_lock(&dts_exp.dur_lock);
			for (i = 0; i < dts_exp.dur_max && got < dn; i++) {
				struct dts_export_dur_entry *e =
					&dts_exp.dur_entries[i];

				if (!e->used)
					continue;
				memcpy(p + (size_t)got * 32, e->digest, 32);
				got++;
			}
			mutex_unlock(&dts_exp.dur_lock);
		}
		h->durable_len = got;
		*out_buf = buf;
		*out_len = (u32)(sizeof(*h) + (size_t)qn * sizeof(u64) +
				 (size_t)tn *
					 sizeof(struct dts_state_export_tomb) +
				 (size_t)pn * sizeof(u64) +
				 (size_t)got * 32);
		return 0;
	}
	return -EAGAIN;
}

static int dts_export_state_validate(const void *payload, u32 len,
				     bool as_importer)
{
	const struct dts_state_exporter *h = payload;
	const u8 *p;
	u64 tail, oldest;
	unsigned long irq;
	u32 i;

	if (!payload || len < sizeof(*h)) {
		pr_info_ratelimited("dtfs_srv: export-state reject: len %u < %zu\n",
				    len, sizeof(*h));
		return -EPROTO;
	}
	if (h->reserved || !h->epoch ||
	    (h->flags & ~(DTS_STATE_EXPORT_F_BASELINE_REQUIRED |
			  DTS_STATE_EXPORT_F_SNAP_DIRTY))) {
		pr_info_ratelimited("dtfs_srv: export-state reject: hdr epoch=%llu flags=%x res=%u\n",
				    (unsigned long long)h->epoch, h->flags,
				    h->reserved);
		return -EPROTO;
	}
	if (h->queue_len > h->qcap || h->tomb_len > h->tcap ||
	    h->pending_len > h->pcap) {
		pr_info_ratelimited("dtfs_srv: export-state reject: lens q=%u/%u t=%u/%u p=%u/%u\n",
				    h->queue_len, h->qcap, h->tomb_len,
				    h->tcap, h->pending_len, h->pcap);
		return -EPROTO;
	}
	if (as_importer &&
	    (h->queue_len > dts_exp.qcap || h->tomb_len > dts_exp.tcap ||
	     h->pending_len > dts_exp.pcap)) {
		pr_info_ratelimited("dtfs_srv: export-state reject: lens over capacity q=%u/%u t=%u/%u p=%u/%u\n",
				    h->queue_len, dts_exp.qcap,
				    h->tomb_len, dts_exp.tcap,
				    h->pending_len, dts_exp.pcap);
		return -E2BIG;
	}
	if (h->durable_len > DTS_STATE_EXPORT_DURABLE_MAX) {
		pr_info_ratelimited("dtfs_srv: export-state reject: durable_len %u\n",
				    h->durable_len);
		return -EPROTO;
	}
	tail = (u64)h->queue_len * sizeof(u64) +
	       (u64)h->tomb_len * sizeof(struct dts_state_export_tomb) +
	       (u64)h->pending_len * sizeof(u64) +
	       (u64)h->durable_len * 32;
	if ((u64)len != sizeof(*h) + tail) {
		pr_info_ratelimited("dtfs_srv: export-state reject: len %u != %zu + %llu\n",
				    len, sizeof(*h), (unsigned long long)tail);
		return -EPROTO;
	}
	p = payload + sizeof(*h);
	for (i = 0; i < h->queue_len; i++) {
		u64 ino;

		memcpy(&ino, p + (size_t)i * sizeof(ino), sizeof(ino));
		if (!ino) {
			pr_info_ratelimited("dtfs_srv: export-state reject: queued ino 0\n");
			return -EPROTO;
		}
	}
	p += (size_t)h->queue_len * sizeof(u64);
	for (i = 0; i < h->tomb_len; i++) {
		struct dts_state_export_tomb t;

		memcpy(&t, p + (size_t)i * sizeof(t), sizeof(t));
		if (!t.ino) {
			pr_info_ratelimited("dtfs_srv: export-state reject: tombstone ino 0\n");
			return -EPROTO;
		}
	}
	p += (size_t)h->tomb_len * sizeof(struct dts_state_export_tomb);
	for (i = 0; i < h->pending_len; i++) {
		u64 seq;

		memcpy(&seq, p + (size_t)i * sizeof(seq), sizeof(seq));
		if (seq > h->next_seq) {
			pr_info_ratelimited("dtfs_srv: export-state reject: pending seq %llu > %llu\n",
					    (unsigned long long)seq,
					    (unsigned long long)h->next_seq);
			return -EPROTO;
		}
	}
	oldest = h->next_seq;
	if (h->pending_len)
		memcpy(&oldest, p, sizeof(oldest));
	if (h->oldest_retained != oldest) {
		pr_info_ratelimited("dtfs_srv: export-state reject: oldest %llu != %llu (pending %u)\n",
				    (unsigned long long)h->oldest_retained,
				    (unsigned long long)oldest, h->pending_len);
		return -EPROTO;
	}
	if (!as_importer)
		return 0;
	/* Restore may only run on a virgin exporter (fresh module load that
	 * never served a checkpoint reader). */
	spin_lock_irqsave(&dts_exp.lock, irq);
	{
		bool virgin = dts_exp.next_seq == 0 && dts_exp.reader == NULL;

		spin_unlock_irqrestore(&dts_exp.lock, irq);
		if (!virgin) {
			pr_info_ratelimited("dtfs_srv: export-state reject: exporter not virgin\n");
			return -EBUSY;
		}
	}
	return 0;
}

int dts_export_state_check(const void *payload, u32 len)
{
	if (!dts_export_ready)
		return -ENODEV;
	return dts_export_state_validate(payload, len, true);
}

int dts_export_state_selfcheck(const void *payload, u32 len)
{
	if (!dts_export_ready)
		return -ENODEV;
	return dts_export_state_validate(payload, len, false);
}

void dts_export_state_restore(const void *payload, u32 len)
{
	const struct dts_state_exporter *h = payload;
	const u8 *tomb_tail, *pending_tail, *durable_tail, *p;
	unsigned long irq;
	u32 i;

	if (!payload || len < sizeof(*h))
		return;
	p = payload + sizeof(*h);
	spin_lock_irqsave(&dts_exp.lock, irq);
	dts_exp.export_epoch = h->epoch;
	dts_exp.epoch_from_import = true;
	dts_exp.next_seq = h->next_seq;
	dts_exp.oldest_retained = h->oldest_retained;
	dts_exp.baseline_required =
		!!(h->flags & DTS_STATE_EXPORT_F_BASELINE_REQUIRED);
	dts_exp.snap_dirty = !!(h->flags & DTS_STATE_EXPORT_F_SNAP_DIRTY);
	dts_exp.qhead = 0;
	dts_exp.qtail = 0;
	dts_exp.qlen = 0;
	for (i = 0; i < h->queue_len; i++) {
		u64 ino;

		memcpy(&ino, p + (size_t)i * sizeof(ino), sizeof(ino));
		dts_exp.queue[dts_exp.qtail] = ino;
		dts_exp.qtail = (dts_exp.qtail + 1) % dts_exp.qcap;
		dts_exp.qlen++;
	}
	tomb_tail = p + (size_t)h->queue_len * sizeof(u64);
	dts_exp.thead = 0;
	dts_exp.ttail = 0;
	dts_exp.tlen = 0;
	for (i = 0; i < h->tomb_len; i++) {
		memcpy(&dts_exp.tomb[dts_exp.ttail],
		       tomb_tail +
			       (size_t)i * sizeof(struct dts_state_export_tomb),
		       sizeof(struct dts_state_export_tomb));
		dts_exp.ttail = (dts_exp.ttail + 1) % dts_exp.tcap;
		dts_exp.tlen++;
	}
	pending_tail = tomb_tail +
		(size_t)h->tomb_len * sizeof(struct dts_state_export_tomb);
	dts_exp.phead = 0;
	dts_exp.ptail = 0;
	dts_exp.plen = 0;
	for (i = 0; i < h->pending_len; i++) {
		memcpy(&dts_exp.pending[dts_exp.ptail].seq,
		       pending_tail + (size_t)i * sizeof(u64), sizeof(u64));
		dts_exp.ptail = (dts_exp.ptail + 1) % dts_exp.pcap;
		dts_exp.plen++;
	}
	spin_unlock_irqrestore(&dts_exp.lock, irq);

	/* Mark every restored queue entry's inode dirty, so a later mutation
	 * on this slot re-queues it at most once (the inode was created by
	 * the state importer with the bit clear).  The importer holds
	 * ns_lock for writing here. */
	for (i = 0; i < h->queue_len; i++) {
		struct dts_inode *inode;
		u64 ino;

		memcpy(&ino, p + (size_t)i * sizeof(ino), sizeof(ino));
		inode = dts_inode_get_locked(ino);
		if (!inode)
			continue;
		spin_lock_irqsave(&dts_exp.lock, irq);
		inode->export_dirty = true;
		spin_unlock_irqrestore(&dts_exp.lock, irq);
		dts_inode_put(inode);
	}

	/* Durable-ack set (bounded; ids may have been re-acked while we were
	 * copying, which the duplicate check absorbs). */
	durable_tail = pending_tail + (size_t)h->pending_len * sizeof(u64);
	mutex_lock(&dts_exp.dur_lock);
	for (i = 0; i < h->durable_len; i++) {
		bool evicted;

		dts_export_durable_add_locked(durable_tail + (size_t)i * 32,
					      &evicted);
	}
	mutex_unlock(&dts_exp.dur_lock);
}

/* ---------------- lifecycle ---------------- */

struct dts_export_reader *dts_export_reader_open(void)
{
	struct dts_export_reader *r;

	if (!dts_export_ready)
		return ERR_PTR(-ENODEV);
	r = kzalloc(sizeof(*r), GFP_KERNEL);
	if (!r)
		return ERR_PTR(-ENOMEM);
	r->active = true;
	r->phase = DTS_EXP_IDLE;
	return r;
}

void dts_export_reader_close(struct dts_export_reader *r)
{
	unsigned long irq;
	bool was_reader = false;

	if (!r)
		return;
	if (READ_ONCE(dts_export_ready)) {
		spin_lock_irqsave(&dts_exp.lock, irq);
		if (dts_export_ready) {
			if (dts_exp.reader == r) {
				dts_exp.reader = NULL;
				was_reader = true;
			}
			if (r->group_active && r->dirty_group) {
				/* Abandoned mid-group: its inode bit was cleared at pick time
				 * and the queue entry is gone, so the stream is no longer
				 * complete for a resumed cursor. */
				dts_exp.baseline_required = true;
				atomic64_inc(&dtfs_srv.stats.export_baseline_required);
			}
		}
		spin_unlock_irqrestore(&dts_exp.lock, irq);
		if (was_reader)
			dts_export_release_pins();
	}
	if (r->content_count) {
		atomic_sub(r->content_count,
			   &dtfs_srv.stats.export_content_inflight);
		r->content_count = 0;
	}
	r->active = false;
	kfree(r);
}

int dts_export_init(void)
{
	if (dts_export_queue_entries < 4)
		dts_export_queue_entries = 4;
	if (dts_export_tomb_entries < 4)
		dts_export_tomb_entries = 4;
	if (dts_export_durable_max < 4)
		dts_export_durable_max = 4;
	if (!dts_export_content_max)
		dts_export_content_max = 1;
	memset(&dts_exp, 0, sizeof(dts_exp));
	spin_lock_init(&dts_exp.lock);
	mutex_init(&dts_exp.dur_lock);
	mutex_init(&dts_exp.pin_lock);
	dts_exp.qcap = dts_export_queue_entries;
	dts_exp.queue = kvmalloc_array(dts_exp.qcap, sizeof(u64), GFP_KERNEL);
	dts_exp.pcap = dts_exp.qcap;
	dts_exp.pending = kvmalloc_array(dts_exp.pcap, sizeof(*dts_exp.pending),
					 GFP_KERNEL);
	dts_exp.tcap = dts_export_tomb_entries;
	dts_exp.tomb = kvmalloc_array(dts_exp.tcap, sizeof(*dts_exp.tomb),
				      GFP_KERNEL);
	dts_exp.dur_max = dts_export_durable_max;
	dts_exp.dur_entries = kvzalloc(array_size(dts_exp.dur_max,
						  sizeof(*dts_exp.dur_entries)),
				       GFP_KERNEL);
	dts_exp.pins = kvzalloc(array_size(DTS_EXPORT_PIN_CAP,
					   sizeof(*dts_exp.pins)),
				GFP_KERNEL);
	if (!dts_exp.queue || !dts_exp.pending || !dts_exp.tomb ||
	    !dts_exp.dur_entries || !dts_exp.pins) {
		kvfree(dts_exp.queue);
		kvfree(dts_exp.pending);
		kvfree(dts_exp.tomb);
		kvfree(dts_exp.dur_entries);
		kvfree(dts_exp.pins);
		memset(&dts_exp, 0, sizeof(dts_exp));
		return -ENOMEM;
	}
	{
		u32 i;

		for (i = 0; i < DTS_EXPORT_DUR_BUCKETS; i++)
			INIT_HLIST_HEAD(&dts_exp.dur_buckets[i]);
	}
	dts_exp.next_seq = 0;
	dts_exp.oldest_retained = 0;	/* == next_seq while nothing is retained */
	/* Export lineage id: the control plane's startup parameter when
	 * pinned, otherwise a per-load fallback.  A managed slot's
	 * start()/activate() replaces it with the activation epoch and an H2
	 * state import always wins (dts_export_state_restore). */
	dts_exp.export_epoch = dts_export_epoch_cfg;
	if (!dts_exp.export_epoch)
		dts_exp.export_epoch = ktime_get_ns() ?: 1;
	dts_exp.epoch_from_import = false;
	WRITE_ONCE(dts_export_ready, true);
	return 0;
}

void dts_export_exit(void)
{
	unsigned long irq;
	u64 *queue;
	struct dts_export_pending *pending;
	struct dts_export_tomb *tomb;
	struct dts_export_dur_entry *dur_entries;
	struct dts_export_pin *pins;

	spin_lock_irqsave(&dts_exp.lock, irq);
	WRITE_ONCE(dts_export_ready, false);
	queue = dts_exp.queue;
	dts_exp.queue = NULL;
	dts_exp.qcap = 0;
	dts_exp.qhead = 0;
	dts_exp.qtail = 0;
	dts_exp.qlen = 0;
	pending = dts_exp.pending;
	dts_exp.pending = NULL;
	dts_exp.pcap = 0;
	dts_exp.phead = 0;
	dts_exp.ptail = 0;
	dts_exp.plen = 0;
	tomb = dts_exp.tomb;
	dts_exp.tomb = NULL;
	dts_exp.tcap = 0;
	dts_exp.thead = 0;
	dts_exp.ttail = 0;
	dts_exp.tlen = 0;
	dts_exp.reader = NULL;
	spin_unlock_irqrestore(&dts_exp.lock, irq);

	dts_export_quiesce_pins(true);

	mutex_lock(&dts_exp.dur_lock);
	dur_entries = dts_exp.dur_entries;
	dts_exp.dur_entries = NULL;
	dts_exp.dur_used = 0;
	dts_exp.dur_max = 0;
	mutex_unlock(&dts_exp.dur_lock);

	mutex_lock(&dts_exp.pin_lock);
	pins = dts_exp.pins;
	dts_exp.pins = NULL;
	mutex_unlock(&dts_exp.pin_lock);

	kvfree(queue);
	kvfree(pending);
	kvfree(tomb);
	kvfree(dur_entries);
	kvfree(pins);
}
