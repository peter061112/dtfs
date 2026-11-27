/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * DTFS kernel-side volatile snapshot registry (DTF1 SNAPSHOT(45)).
 *
 * Design and semantics: prd/kernel-snapshot.md.  A snapshot is a named,
 * detached deep copy of a namespace subtree (core.c dts_snap_copy_detached)
 * whose regular-file data trees are shared O(1) with the source; the
 * registry holds one reference on the copy's root so the whole subtree stays
 * alive.  Everything here is memory state of dtfs_srv.ko: a module unload
 * (or service restart) drops all snapshots, and nothing is checkpointed.
 * This is deliberately NOT the Rust durable snapshot face (own RPC,
 * checkpointed, cross-node); the two do not interoperate.
 *
 * Locking: dts_snap_lock is taken first, dtfs_srv.ns_lock (write) second;
 * no other path takes dts_snap_lock, so the order cannot invert.  LIST only
 * needs the registry lock; CREATE/DELETE/CLONE touch inodes under ns_lock.
 */
#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/timekeeping.h>
#include <asm/unaligned.h>

#include "dtfs_srv.h"

struct dts_snap {
	struct list_head node;
	u64 seq;		/* monotonic creation order (LIST cursor) */
	u64 root_ino;
	u64 created_ns;
	u64 inodes;		/* copied inodes owned by this snapshot */
	u32 uid;		/* creator (delete rights) */
	u32 len;
	char name[];
};

static DEFINE_MUTEX(dts_snap_lock);
static LIST_HEAD(dts_snaps);
static unsigned int dts_snap_count;
static u64 dts_snap_next_seq = 1;

static unsigned int dts_param_max_snapshots = 64;
module_param_named(max_snapshots, dts_param_max_snapshots, uint, 0644);
MODULE_PARM_DESC(max_snapshots, "maximum live volatile snapshots (default 64)");

static struct dts_snap *dts_snap_find(const char *name, u32 len)
{
	struct dts_snap *s;

	list_for_each_entry(s, &dts_snaps, node) {
		if (s->len == len && !memcmp(s->name, name, len))
			return s;
	}
	return NULL;
}

static void dts_snap_stats_account(struct dts_snap *s, int sign)
{
	atomic64_add(sign * (s64)s->inodes, &dtfs_srv.stats.snapshot_inodes);
}

int dts_snap_module_init(void)
{
	return 0;
}

void dts_snap_module_exit(void)
{
	struct dts_snap *s, *tmp;

	mutex_lock(&dts_snap_lock);
	list_for_each_entry_safe(s, tmp, &dts_snaps, node) {
		list_del(&s->node);
		dts_snap_stats_account(s, -1);
		kfree(s);
	}
	if (dts_snap_count)
		pr_info("dtfs_srv: dropping %u volatile snapshots at unload\n",
			dts_snap_count);
	dts_snap_count = 0;
	mutex_unlock(&dts_snap_lock);
	/* Reset the exported counters so a stop/start cycle never reports
	 * stale values (dtfs_srv.stats is zeroed by the loader on re-init). */
	atomic64_set(&dtfs_srv.stats.snapshots_live, 0);
	atomic64_set(&dtfs_srv.stats.snapshot_inodes, 0);
}

int dts_snap_create(u32 uid, u64 src_ino, const char *name, u32 len,
		    u8 *out, u32 *out_len)
{
	struct dtfs_snap_create_reply *rep = (struct dtfs_snap_create_reply *)out;
	struct dts_snap *entry;
	struct dts_inode *src, *root;
	u64 n_inodes = 0;
	int ret;

	ret = dts_name_valid(name, len);
	if (ret)
		return ret;
	entry = kmalloc(sizeof(*entry) + len + 1, GFP_KERNEL);
	if (!entry)
		return -ENOMEM;

	mutex_lock(&dts_snap_lock);
	if (dts_snap_find(name, len)) {
		ret = -EEXIST;
		goto out_free;
	}
	if (dts_snap_count >= READ_ONCE(dts_param_max_snapshots)) {
		ret = -ENOSPC;
		goto out_free;
	}
	down_write(&dtfs_srv.ns_lock);
	src = dts_inode_get_locked(src_ino);
	if (!src) {
		ret = -ENOENT;
		goto out_unlock;
	}
	/* Snapshot roots are directory or regular-file inodes only.  Other
	 * kinds have no meaningful tree/byte capture (a symlink target or a
	 * FIFO is not a subtree) and their union payload must never reach the
	 * directory teardown; reject them explicitly instead of half-copying. */
	if (src->kind != DTS_KIND_DIR && src->kind != DTS_KIND_REG) {
		ret = -EOPNOTSUPP;
		dts_inode_put(src);
		goto out_unlock;
	}
	root = dts_snap_copy_detached(src, &n_inodes);
	dts_inode_put(src);
	if (IS_ERR(root)) {
		ret = PTR_ERR(root);
		goto out_unlock;
	}
	/* The copy carries an extra caller reference: it becomes the registry's
	 * pin on the snapshot root. */
	entry->seq = dts_snap_next_seq++;
	entry->root_ino = root->ino;
	entry->created_ns = ktime_get_real_ns();
	entry->inodes = n_inodes;
	entry->uid = uid;
	entry->len = len;
	memcpy(entry->name, name, len);
	entry->name[len] = 0;
	list_add_tail(&entry->node, &dts_snaps);
	dts_snap_count++;
	up_write(&dtfs_srv.ns_lock);
	/* M5 K1: the export stream re-emits the registry when it changes. */
	dts_export_note_snapshot();

	rep->root_ino = cpu_to_be64(entry->root_ino);
	rep->created_ns = cpu_to_be64(entry->created_ns);
	rep->seq = cpu_to_be32((u32)entry->seq);
	rep->reserved = 0;
	*out_len = sizeof(*rep);
	atomic64_inc(&dtfs_srv.stats.snapshot_creates);
	atomic64_inc(&dtfs_srv.stats.snapshots_live);
	atomic64_add(n_inodes, &dtfs_srv.stats.snapshot_inodes);
	mutex_unlock(&dts_snap_lock);
	return 0;

out_unlock:
	up_write(&dtfs_srv.ns_lock);
out_free:
	mutex_unlock(&dts_snap_lock);
	kfree(entry);
	return ret;
}

int dts_snap_list(u64 cursor, u32 max_entries, u8 *out, u32 capacity,
		  u32 *out_len)
{
	struct dtfs_snap_list_header *hdr = (struct dtfs_snap_list_header *)out;
	struct dts_snap *s;
	u32 at = sizeof(*hdr), count = 0;
	bool more = false;

	if (capacity < sizeof(*hdr) || !max_entries)
		return -EINVAL;
	mutex_lock(&dts_snap_lock);
	list_for_each_entry(s, &dts_snaps, node) {
		u32 need = sizeof(struct dtfs_snap_entry) + s->len;

		if (s->seq <= cursor)
			continue;
		if (count >= max_entries || at + need > capacity) {
			more = true;
			break;
		}
		put_unaligned_be64(s->seq, out + at);
		put_unaligned_be64(s->root_ino, out + at + 8);
		put_unaligned_be64(s->created_ns, out + at + 16);
		put_unaligned_be32(s->uid, out + at + 24);
		put_unaligned_be32(s->len, out + at + 28);
		memcpy(out + at + sizeof(struct dtfs_snap_entry), s->name, s->len);
		at += need;
		count++;
	}
	mutex_unlock(&dts_snap_lock);
	hdr->count = cpu_to_be32(count);
	hdr->flags = cpu_to_be32(more ? DTFS_SNAP_LIST_MORE : 0);
	*out_len = at;
	atomic64_inc(&dtfs_srv.stats.snapshot_list_ops);
	return 0;
}

int dts_snap_delete(u32 uid, const char *name, u32 len, u8 *out, u32 *out_len)
{
	struct dtfs_snap_delete_reply *rep = (struct dtfs_snap_delete_reply *)out;
	struct dts_snap *entry;
	struct dts_inode *root;
	int ret;

	ret = dts_name_valid(name, len);
	if (ret)
		return ret;
	mutex_lock(&dts_snap_lock);
	entry = dts_snap_find(name, len);
	if (!entry) {
		/* Idempotent delete: a retried or racing delete still succeeds. */
		rep->existed = cpu_to_be32(0);
		rep->reserved = 0;
		*out_len = sizeof(*rep);
		mutex_unlock(&dts_snap_lock);
		return 0;
	}
	if (uid != 0 && uid != entry->uid) {
		mutex_unlock(&dts_snap_lock);
		return -EPERM;
	}
	down_write(&dtfs_srv.ns_lock);
	root = dts_inode_get_locked(entry->root_ino);
	if (root) {
		dts_snap_destroy_tree(root);	/* consumes the transient ref */
		/* Drop the registry's pin; the root reaps now unless a handle
		 * or in-flight reference still holds it. */
		dts_inode_put(root);
		dts_inode_free_if_unlinked(root);
	}
	up_write(&dtfs_srv.ns_lock);
	list_del(&entry->node);
	dts_snap_count--;
	dts_snap_stats_account(entry, -1);
	atomic64_dec(&dtfs_srv.stats.snapshots_live);
	atomic64_inc(&dtfs_srv.stats.snapshot_deletes);
	kfree(entry);
	dts_export_note_snapshot();
	rep->existed = cpu_to_be32(1);
	rep->reserved = 0;
	*out_len = sizeof(*rep);
	mutex_unlock(&dts_snap_lock);
	return 0;
}

int dts_snap_clone(u64 dst_dir_ino, const char *name, u32 len,
		   const char *target, u32 tlen, u8 *out, u32 *out_len)
{	struct dts_snap *entry;
	struct dts_inode *dst_dir, *src, *new_root;
	u64 n_inodes = 0;
	int ret;

	ret = dts_name_valid(name, len);
	if (ret)
		return ret;
	ret = dts_name_valid(target, tlen);
	if (ret)
		return ret;
	mutex_lock(&dts_snap_lock);
	entry = dts_snap_find(name, len);
	if (!entry) {
		ret = -ENOENT;
		goto out_unlock_snap;
	}
	down_write(&dtfs_srv.ns_lock);
	dst_dir = dts_inode_get_locked(dst_dir_ino);
	if (!dst_dir) {
		ret = -ENOENT;
		goto out_unlock_ns;
	}
	src = dts_inode_get_locked(entry->root_ino);
	if (!src) {
		ret = -ENOENT;
		goto out_put_dir;
	}
	new_root = dts_snap_clone_into(src, dst_dir, target, tlen, &n_inodes);
	dts_inode_put(src);
	if (IS_ERR(new_root)) {
		ret = PTR_ERR(new_root);
		goto out_put_dir;
	}
	/* Reply with the new root's stat so the client can fold the entry into
	 * its local-first directory snapshot. */
	dts_stat_fill((struct dtfs_stat *)out, new_root);
	*out_len = sizeof(struct dtfs_stat);
	/* The named copy is live namespace now; drop the caller reference. */
	dts_inode_put(new_root);
	dts_inode_put_locked(dst_dir);
	up_write(&dtfs_srv.ns_lock);

	atomic64_inc(&dtfs_srv.stats.snapshot_clones);
	mutex_unlock(&dts_snap_lock);
	return 0;

out_put_dir:
	dts_inode_put_locked(dst_dir);
out_unlock_ns:
	up_write(&dtfs_srv.ns_lock);
out_unlock_snap:
	mutex_unlock(&dts_snap_lock);
	return ret;
}

/* M5 K1 export: next registry entry after *cursor in creation order (the
 * registry list is append-ordered and seq is monotonic, so a seq cursor
 * walks it deterministically).  Returns 0 on an entry, -ENOENT at the end. */
int dts_snap_export_next(u64 *cursor, struct dts_snap_export *out)
{
	struct dts_snap *s;
	int ret = -ENOENT;

	if (!cursor || !out)
		return -EINVAL;
	mutex_lock(&dts_snap_lock);
	list_for_each_entry(s, &dts_snaps, node) {
		if (s->seq <= *cursor)
			continue;
		out->seq = s->seq;
		out->root_ino = s->root_ino;
		out->created_ns = s->created_ns;
		out->inodes = s->inodes;
		out->uid = s->uid;
		out->name_len = s->len;
		memcpy(out->name, s->name, s->len);
		out->name[s->len] = 0;
		*cursor = s->seq;
		ret = 0;
		break;
	}
	mutex_unlock(&dts_snap_lock);
	return ret;
}

/* A13 H2 state import: recreate one registry entry with its original seq
 * and take the registry's reference on the (already imported) root inode.
 * Self-contained: takes dts_snap_lock first and ns_lock (read) second, the
 * same order as dts_snap_create, so it must be called WITHOUT ns_lock
 * held (the importer drops its write lock before this phase). */
int dts_snap_state_import(u64 seq, u64 root_ino, u64 created_ns, u64 inodes,
			  u32 uid, const char *name, u32 len)
{
	struct dts_snap *entry;
	struct dts_inode *root;
	int ret = 0;

	if (!name || !len || len > DTFS_SNAP_NAME_MAX)
		return -EINVAL;
	ret = dts_name_valid(name, len);
	if (ret)
		return ret;
	entry = kzalloc(sizeof(*entry) + len + 1, GFP_KERNEL);
	if (!entry)
		return -ENOMEM;
	mutex_lock(&dts_snap_lock);
	if (dts_snap_find(name, len)) {
		mutex_unlock(&dts_snap_lock);
		kfree(entry);
		return -EEXIST;
	}
	down_read(&dtfs_srv.ns_lock);
	root = dts_inode_get_locked(root_ino);
	up_read(&dtfs_srv.ns_lock);
	if (!root) {
		mutex_unlock(&dts_snap_lock);
		kfree(entry);
		return -ENOENT;
	}
	entry->seq = seq;
	entry->root_ino = root_ino;
	entry->created_ns = created_ns;
	entry->inodes = inodes;
	entry->uid = uid;
	entry->len = len;
	memcpy(entry->name, name, len);
	entry->name[len] = 0;
	list_add_tail(&entry->node, &dts_snaps);
	dts_snap_count++;
	if (seq >= dts_snap_next_seq)
		dts_snap_next_seq = seq + 1;
	/* The inode reference taken above becomes the registry pin (the entry
	 * keeps the whole subtree alive, exactly like dts_snap_create). */
	mutex_unlock(&dts_snap_lock);
	dts_snap_stats_account(entry, 1);
	atomic64_inc(&dtfs_srv.stats.snapshots_live);
	atomic64_inc(&dtfs_srv.stats.snapshot_creates);
	dts_export_note_snapshot();
	return 0;
}

/* A13 H2: registry size for the import emptiness precondition. */
u32 dts_snap_state_count(void)
{
	u32 n;

	mutex_lock(&dts_snap_lock);
	n = dts_snap_count;
	mutex_unlock(&dts_snap_lock);
	return n;
}
