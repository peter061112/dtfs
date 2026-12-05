/* SPDX-License-Identifier: GPL-2.0 */
/*
 * DTFS server directory-usage cache (2026-11-16 user ruling, K-13/K-14).
 *
 * USAGE(43) answers "how many bytes/files live under this directory" from a
 * per-inode cache with a 60 s TTL.  The user ruling allows minute-level
 * error and demands a fast return: a cache hit is one hash lookup plus a
 * fixed-size reply, and a cold entry answers WARMING immediately while the
 * subtree walk runs on a workqueue.  Nothing here touches the write path.
 *
 * The walk itself is a BFS over directory entries: each directory's entries
 * are scanned under ns_lock read (the READDIR pattern) and each child's
 * size/kind is read under its own lock.  Hardlinks are counted once per
 * name (du semantics differ; documented approximation, trees we serve have
 * no hardlink farms).  On any allocation or walk failure the previous value
 * (if any) is kept and the entry reports DEGRADED.
 */
#include <linux/hashtable.h>
#include <linux/ktime.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/wait.h>
#include <linux/workqueue.h>

#include "dtfs_srv.h"
#include "dtfs_srv_usage.h"
#include "dtf1_proto.h"

/* Bound the cache: one entry per queried inode, never evicted (pointers
 * stay valid for waiters), ~80 B each.  64Ki entries ≈ 5 MiB worst case. */
#define DTS_USAGE_MAX_ENTRIES 65536U
/* Grown by doubling; a 1M-directory tree needs ~8 MiB of frontier. */
#define DTS_USAGE_QUEUE_MAX (1U << 20)

struct dts_usage_entry {
	struct hlist_node node;
	struct list_head pending;
	u64 ino;
	u64 used_bytes;
	u64 files;
	u64 computed_ms;	/* 0 = never computed */
	u64 gen;		/* bumped on every successful compute */
	bool queued;		/* refresh work item pending for this entry */
	bool failed;		/* the last compute failed */
};

static DEFINE_HASHTABLE(dts_usage_hash, 10);	/* 1024 buckets */
static LIST_HEAD(dts_usage_pending);
static DEFINE_SPINLOCK(dts_usage_lock);
static DECLARE_WAIT_QUEUE_HEAD(dts_usage_wait);
static struct workqueue_struct *dts_usage_wq;
static struct work_struct dts_usage_work;
static atomic_t dts_usage_entries = ATOMIC_INIT(0);

/* Reap-aware drop uses exported dts_put() from dtfs_srv_core.c. */

static struct dts_usage_entry *dts_usage_lookup(u64 ino)
{
	struct dts_usage_entry *e;

	hash_for_each_possible(dts_usage_hash, e, node, ino) {
		if (e->ino == ino)
			return e;
	}
	return NULL;
}

/* Look up or create the cache entry for @ino.  Allocation happens outside
 * the lock; the entry table is fixed-size and entries are never freed while
 * the module is loaded, so a returned pointer stays valid. */
static struct dts_usage_entry *dts_usage_entry(u64 ino)
{
	struct dts_usage_entry *e, *new;

	spin_lock(&dts_usage_lock);
	e = dts_usage_lookup(ino);
	spin_unlock(&dts_usage_lock);
	if (e)
		return e;

	new = kzalloc(sizeof(*new), GFP_KERNEL);
	if (!new)
		return NULL;
	INIT_LIST_HEAD(&new->pending);
	new->ino = ino;

	spin_lock(&dts_usage_lock);
	e = dts_usage_lookup(ino);
	if (e) {
		spin_unlock(&dts_usage_lock);
		kfree(new);
		return e;
	}
	if (atomic_read(&dts_usage_entries) >= DTS_USAGE_MAX_ENTRIES) {
		spin_unlock(&dts_usage_lock);
		kfree(new);
		return NULL;
	}
	hash_add(dts_usage_hash, &new->node, ino);
	atomic_inc(&dts_usage_entries);
	spin_unlock(&dts_usage_lock);
	return new;
}

/* Enqueue a background recompute; called with dts_usage_lock held. */
static void dts_usage_queue_locked(struct dts_usage_entry *e)
{
	if (e->queued)
		return;
	WRITE_ONCE(e->queued, true);
	list_add_tail(&e->pending, &dts_usage_pending);
	queue_work(dts_usage_wq, &dts_usage_work);
}

/* BFS the subtree rooted at @root summing logical file bytes and inode
 * count.  Runs in workqueue context; never holds ns_lock across the whole
 * walk, only while scanning one directory's entry list. */
static int dts_usage_walk(u64 root, u64 *bytes_out, u64 *files_out)
{
	size_t cap = 1024, head = 0, tail = 0;
	u64 *queue;
	u64 bytes = 0, files = 0;

	queue = kvmalloc_array(cap, sizeof(*queue), GFP_KERNEL);
	if (!queue)
		return -ENOMEM;
	queue[tail++] = root;

	while (head < tail) {
		struct dts_inode *dir;
		struct dts_dirent *de;
		u64 ino = queue[head++];
		u64 dir_size = 0;

		dir = dts_inode_get(ino);
		if (!dir)
			continue;	/* reaped between enqueue and visit */
		if (dir->kind != DTS_KIND_DIR) {
			dts_put(dir);
			continue;
		}
		mutex_lock(&dir->lock);
		dir_size = dir->size;
		mutex_unlock(&dir->lock);
		bytes += dir_size;
		files++;

		down_read(&dtfs_srv.ns_lock);
		list_for_each_entry(de, &dir->u.dir.entries, node) {
			struct dts_inode *child;
			u64 size;
			u32 kind;

			child = dts_inode_get_locked(de->ino);
			if (!child)
				continue;
			mutex_lock(&child->lock);
			kind = child->kind;
			size = child->size;
			mutex_unlock(&child->lock);
			refcount_dec(&child->refs);
			if (kind == DTS_KIND_DIR) {
				if (tail == cap) {
					size_t live = tail - head;
					size_t ncap = cap * 2;
					u64 *grown;

					if (head >= cap / 2 ||
					    (ncap > DTS_USAGE_QUEUE_MAX &&
					     head > 0)) {
						if (live)
							memmove(queue,
								queue + head,
								live * sizeof(*queue));
						head = 0;
						tail = live;
					} else {
						if (ncap > DTS_USAGE_QUEUE_MAX) {
							up_read(&dtfs_srv.ns_lock);
							dts_put(dir);
							kvfree(queue);
							return -ENOMEM;
						}
						grown = kvmalloc_array(ncap,
								       sizeof(*queue),
								       GFP_KERNEL);
						if (!grown) {
							up_read(&dtfs_srv.ns_lock);
							dts_put(dir);
							kvfree(queue);
							return -ENOMEM;
						}
						if (live)
							memcpy(grown,
							       queue + head,
							       live * sizeof(*queue));
						kvfree(queue);
						queue = grown;
						cap = ncap;
						head = 0;
						tail = live;
					}
				}
				queue[tail++] = de->ino;
			} else {
				bytes += size;
				files++;
			}
		}
		up_read(&dtfs_srv.ns_lock);
		dts_put(dir);
		cond_resched();
	}
	kvfree(queue);
	*bytes_out = bytes;
	*files_out = files;
	return 0;
}

static void dts_usage_compute_entry(struct dts_usage_entry *e)
{
	u64 bytes = 0, files = 0;
	int ret;

	ret = dts_usage_walk(e->ino, &bytes, &files);
	spin_lock(&dts_usage_lock);
	if (!ret) {
		e->used_bytes = bytes;
		e->files = files;
		e->computed_ms = div_u64(ktime_get_ns(), NSEC_PER_MSEC);
		WRITE_ONCE(e->gen, e->gen + 1);
		e->failed = false;
	} else {
		e->failed = true;
	}
	WRITE_ONCE(e->queued, false);
	spin_unlock(&dts_usage_lock);
	wake_up_all(&dts_usage_wait);
}

static void dts_usage_workfn(struct work_struct *work)
{
	LIST_HEAD(batch);
	struct dts_usage_entry *e, *tmp;

	spin_lock(&dts_usage_lock);
	list_splice_init(&dts_usage_pending, &batch);
	spin_unlock(&dts_usage_lock);

	list_for_each_entry_safe(e, tmp, &batch, pending) {
		list_del_init(&e->pending);
		dts_usage_compute_entry(e);
	}
}

static void dts_usage_fill_entry(struct dts_usage_entry *e, u64 now,
				 struct dtfs_usage_reply *out)
{
	u64 age = e->computed_ms && now > e->computed_ms ?
		  now - e->computed_ms : 0;
	u32 state;

	if (!e->computed_ms)
		state = DTFS_USAGE_WARMING;
	else if (e->failed)
		state = DTFS_USAGE_DEGRADED;
	else if (age > DTFS_USAGE_TTL_MS)
		state = DTFS_USAGE_STALE;
	else
		state = DTFS_USAGE_NORMAL;

	out->used_bytes = cpu_to_be64(e->used_bytes);
	out->files = cpu_to_be64(e->files);
	out->age_ms = cpu_to_be64(age);
	out->state = cpu_to_be32(state);
	out->reserved = 0;
}

/* Answer one USAGE query.  @wait_ms bounds an optional wait for a fresh
 * value (flags bit WAIT); the reply always carries whatever the cache has
 * right now. */
int dts_usage_query(u64 ino, u32 flags, u32 wait_ms,
		    struct dtfs_usage_reply *out)
{
	struct dts_usage_entry *e;
	u64 gen_before = 0;
	bool waitable = false;

	e = dts_usage_entry(ino);
	if (!e) {
		/* Entry table exhausted: answer WARMING without caching. */
		out->used_bytes = 0;
		out->files = 0;
		out->age_ms = 0;
		out->state = cpu_to_be32(DTFS_USAGE_WARMING);
		out->reserved = 0;
		return 0;
	}

	spin_lock(&dts_usage_lock);
	{
		u64 now = div_u64(ktime_get_ns(), NSEC_PER_MSEC);
		u64 age = e->computed_ms && now > e->computed_ms ?
			  now - e->computed_ms : 0;

		if (!e->computed_ms || e->failed ||
		    age > DTFS_USAGE_TTL_MS ||
		    (flags & DTFS_USAGE_REFRESH))
			dts_usage_queue_locked(e);
		dts_usage_fill_entry(e, now, out);
		gen_before = e->gen;
		waitable = (flags & DTFS_USAGE_WAIT) && e->queued;
	}
	spin_unlock(&dts_usage_lock);

	if (waitable && wait_ms) {
		unsigned long timeout;

		if (wait_ms > 30000U)
			wait_ms = 30000U;
		timeout = msecs_to_jiffies(wait_ms);
		wait_event_interruptible_timeout(dts_usage_wait,
						 !READ_ONCE(e->queued) ||
						 READ_ONCE(e->gen) != gen_before,
						 timeout);
		spin_lock(&dts_usage_lock);
		dts_usage_fill_entry(e, div_u64(ktime_get_ns(), NSEC_PER_MSEC), out);
		spin_unlock(&dts_usage_lock);
	}
	return 0;
}

int dts_usage_init(void)
{
	spin_lock_init(&dts_usage_lock);
	INIT_WORK(&dts_usage_work, dts_usage_workfn);
	init_waitqueue_head(&dts_usage_wait);
	dts_usage_wq = alloc_ordered_workqueue("dtfs_usage", 0);
	if (!dts_usage_wq)
		return -ENOMEM;
	return 0;
}

void dts_usage_exit(void)
{
	struct dts_usage_entry *e;
	struct hlist_node *tmp;
	int b;

	if (dts_usage_wq) {
		cancel_work_sync(&dts_usage_work);
		destroy_workqueue(dts_usage_wq);
		dts_usage_wq = NULL;
	}
	hash_for_each_safe(dts_usage_hash, b, tmp, e, node) {
		hash_del(&e->node);
		kfree(e);
	}
	atomic_set(&dts_usage_entries, 0);
}
