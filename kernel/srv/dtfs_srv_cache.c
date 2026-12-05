/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * DTFS kernel server local disk chunk store (dtfs_srv local-cache, 800G tier).
 *
 * Product contract: prd/kernel-server-local-cache.md. This file owns the
 * *disk* half only:
 *
 *   - an offset allocator (gen_pool over one preallocated cache file),
 *   - O_DIRECT read/write with page-aligned bounce buffers,
 *   - a bounded IO work queue with a caller-side timeout, so a slow or hung
 *     disk never blocks a server thread forever,
 *   - explicit accounting and a startup self-test.
 *
 * The chunk store itself (cid -> descriptor, DIRTY/CLEAN residency, LRU and
 * writeback policy) lives in dtfs_srv_chunk.c and attaches through these
 * helpers. The disk tier is a cache/staging tier, never a durability
 * authority: no fsync, no recovery, and a module reload starts with an empty
 * allocator and an empty index, so stale bytes are unreachable.
 */
#include <linux/atomic.h>
#include <linux/completion.h>
#include <linux/delay.h>
#include <linux/errno.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/genalloc.h>
#include <linux/jiffies.h>
#include <linux/kernel.h>
#include <linux/kref.h>
#include <linux/limits.h>
#include <linux/log2.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/namei.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/statfs.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/workqueue.h>

#include "dtfs_srv_cache.h"

/* Offset 0 is reserved so gen_pool_alloc()'s 0 cannot be a valid allocation. */
#define DTS_CACHE_BASE_OFFSET	4096ULL
#define DTS_CACHE_MIN_ORDER	12	/* 4 KiB allocation granularity */
#define DTS_CACHE_MAX_IO	(1U << 20)
#define DTS_CACHE_IO_NAME	"dtfs_cache_io"

static char dts_cache_dir[PATH_MAX];
module_param_string(cache_dir, dts_cache_dir, sizeof(dts_cache_dir), 0444);
MODULE_PARM_DESC(cache_dir, "absolute directory for the local chunk cache (empty disables)");

static unsigned long dts_cache_bytes;
module_param_named(cache_bytes, dts_cache_bytes, ulong, 0444);
MODULE_PARM_DESC(cache_bytes, "local disk budget in bytes (0 disables)");

static unsigned long dts_cache_min_free = 64ULL << 30;
module_param_named(cache_min_free_bytes, dts_cache_min_free, ulong, 0444);
MODULE_PARM_DESC(cache_min_free_bytes, "free-space floor kept for the node");

static unsigned long dts_cache_index_bytes = 256ULL << 20;
module_param_named(cache_index_bytes, dts_cache_index_bytes, ulong, 0444);
MODULE_PARM_DESC(cache_index_bytes, "in-memory descriptor/index budget (enforced by the chunk store)");

static unsigned int dts_cache_workers = 4;
module_param_named(cache_writeback_workers, dts_cache_workers, uint, 0444);
MODULE_PARM_DESC(cache_writeback_workers, "bounded cache IO workers (1..8)");

static unsigned int dts_cache_io_timeout_ms = 5000;
module_param_named(cache_io_timeout_ms, dts_cache_io_timeout_ms, uint, 0444);
MODULE_PARM_DESC(cache_io_timeout_ms, "caller-side timeout for one cache IO");

static bool dts_cache_run_selftest;
module_param_named(cache_selftest, dts_cache_run_selftest, bool, 0444);
MODULE_PARM_DESC(cache_selftest, "run the cache disk self-test at module init");

/* Test-only（H26 失败注入）：selftest 通过后强制 finalize 失败，验证 init
 * 错误级联走有界拆除且能立即返回。绝不在生产设置。 */
static bool dts_cache_test_fail_finalize;
module_param_named(cache_test_fail_finalize, dts_cache_test_fail_finalize,
		   bool, 0644);
MODULE_PARM_DESC(cache_test_fail_finalize,
		 "test-only: fail module init right after a passing cache self-test");

/*
 * Disk health gate (prd/kernel-server-local-cache.md "盘故障健康门控"):
 * consecutive writeback IO failures pause the disk lane; a single probe after
 * the cooldown decides whether it reopens.  The counters and the probe are
 * also how the QEMU gate pins the behaviour: cache_gate_cooldown_ms is
 * shortened there.
 */
static unsigned int dts_cache_gate_threshold = 4;
module_param_named(cache_gate_fail_threshold, dts_cache_gate_threshold, uint, 0644);
MODULE_PARM_DESC(cache_gate_fail_threshold,
		 "consecutive writeback IO failures before the disk lane is gated (1..64, default 4)");

static unsigned int dts_cache_gate_cooldown = 5000;
module_param_named(cache_gate_cooldown_ms, dts_cache_gate_cooldown, uint, 0644);
MODULE_PARM_DESC(cache_gate_cooldown_ms,
		 "gate cooldown before a single writeback probe, ms (100..600000, default 5000)");

/*
 * Test-only fault injection: after N writeback writes succeeded, every later
 * writeback write fails with -EIO until the parameter is reset.  Lets the VM
 * gate drive the health gate deterministically without blkdebug.
 */
static unsigned int dts_cache_fault_after;
module_param_named(cache_fault_writes_after, dts_cache_fault_after, uint, 0644);
MODULE_PARM_DESC(cache_fault_writes_after,
		 "test-only: fail writeback IO after N writes (0 = off)");

static DEFINE_SPINLOCK(dts_cache_gate_lock);
static bool dts_cache_gated;
static unsigned int dts_cache_gate_streak;
static unsigned long dts_cache_gate_reopen;	/* jiffies */
static bool dts_cache_gate_probe;
static atomic64_t dts_cache_gate_trips = ATOMIC64_INIT(0);
static atomic64_t dts_cache_gate_probe_ok = ATOMIC64_INIT(0);
static atomic64_t dts_cache_gate_probe_fail = ATOMIC64_INIT(0);
static atomic64_t dts_cache_fault_writes = ATOMIC64_INIT(0);
static atomic64_t dts_cache_index_used = ATOMIC64_INIT(0);

static struct file *dts_cache_file;
/* Selftest 卡死时把文件交给惰性回收（见 dts_cache_init 的失败分支）。 */
static struct file *dts_cache_file_quarantined;
static struct gen_pool *dts_cache_pool;
static struct workqueue_struct *dts_cache_wq;
static char dts_cache_path[PATH_MAX];

static atomic64_t dts_cache_used_bytes = ATOMIC64_INIT(0);
static atomic64_t dts_cache_chunk_count = ATOMIC64_INIT(0);
static atomic64_t dts_cache_reads = ATOMIC64_INIT(0);
static atomic64_t dts_cache_writes = ATOMIC64_INIT(0);
static atomic64_t dts_cache_read_bytes = ATOMIC64_INIT(0);
static atomic64_t dts_cache_write_bytes = ATOMIC64_INIT(0);
static atomic64_t dts_cache_errors = ATOMIC64_INIT(0);
static atomic64_t dts_cache_timeouts = ATOMIC64_INIT(0);

struct dts_io_job {
	struct work_struct work;
	struct completion done;
	struct kref refs;
	struct list_head node;	/* H26: in-flight job registry (for cancel) */
	struct list_head snapshot_node;	/* temporary list owned by cancel_pending */
	atomic_t started;	/* set as the very first worker instruction */
	struct file *file;	/* refcounted cache file pinned for this job */
	bool write;
	u64 off;
	u32 len;
	void *owned;		/* page-aligned buffer owned by the job */
	int ret;
};

/* H26: registry of submitted (not necessarily completed) IO jobs so the
 * bounded teardown path can cancel works that never started. */
static LIST_HEAD(dts_io_jobs_rt);
static DEFINE_SPINLOCK(dts_io_jobs_lock);

/*
 * In-flight slot protection (C1): a caller-side timeout must never let the
 * disk slot be recycled while the worker may still read/write it.  Every
 * submitted IO registers its byte range here; dts_cache_free() defers the
 * gen_pool_free until no in-flight range overlaps the slot any more.
 */
struct dts_flight {
	struct list_head node;
	u64 off;
	u32 len;
};

struct dts_deferred_free {
	struct list_head node;
	u64 off;
	u32 len;
};

static LIST_HEAD(dts_flight_list);
static LIST_HEAD(dts_deferred_free_list);
static DEFINE_MUTEX(dts_flight_lock);

static bool dts_range_overlaps(u64 a, u32 alen, u64 b, u32 blen)
{
	return a < b + blen && b < a + alen;
}

static int dts_flight_get(u64 off, u32 len)
{
	struct dts_flight *f;

	mutex_lock(&dts_flight_lock);
	f = kmalloc(sizeof(*f), GFP_KERNEL);
	if (!f) {
		mutex_unlock(&dts_flight_lock);
		return -ENOMEM;
	}
	f->off = off;
	f->len = len;
	list_add_tail(&f->node, &dts_flight_list);
	mutex_unlock(&dts_flight_lock);
	return 0;
}

static void dts_cache_free_now(u64 off, u32 len);

static void dts_flight_put(u64 off, u32 len)
{
	struct dts_flight *f, *ftmp;
	struct dts_deferred_free *d, *dtmp;
	LIST_HEAD(ready);
	bool overlap;

	mutex_lock(&dts_flight_lock);
	list_for_each_entry_safe(f, ftmp, &dts_flight_list, node) {
		if (f->off == off && f->len == len) {
			list_del(&f->node);
			kfree(f);
			break;
		}
	}
	/* Release any deferred slot frees whose overlap has drained. */
	list_for_each_entry_safe(d, dtmp, &dts_deferred_free_list, node) {
		overlap = false;
		list_for_each_entry(f, &dts_flight_list, node) {
			if (dts_range_overlaps(d->off, d->len, f->off, f->len)) {
				overlap = true;
				break;
			}
		}
		if (!overlap) {
			list_del(&d->node);
			list_add_tail(&d->node, &ready);
		}
	}
	mutex_unlock(&dts_flight_lock);
	list_for_each_entry_safe(d, dtmp, &ready, node) {
		list_del(&d->node);
		dts_cache_free_now(d->off, d->len);
		kfree(d);
	}
}

static bool dts_cache_flights_outstanding(void)
{
	bool any;

	mutex_lock(&dts_flight_lock);
	any = !list_empty(&dts_flight_list);
	mutex_unlock(&dts_flight_lock);
	return any;
}

static void dts_io_release(struct kref *refs);

/*
 * H26: 有界拆除的取消步骤——把"已入队但从未开始"的 work 逐个取消：worker
 * 第一行把 started 置 1，因此 cancel_work_sync() 返回后 started==0 可证明
 * 该 work 没有执行；此时替它执行 worker 的收尾（补结果、完成、丢弃 worker
 * 引用），在飞登记与模块引用随之归零。已开始的 work 绝不 cancel_work_sync
 *（那会等在挂死 IO 上），留给惰性回收。
 */
static void dts_cache_cancel_pending(void)
{
	struct dts_io_job *job, *tmp;
	LIST_HEAD(snapshot);

	spin_lock(&dts_io_jobs_lock);
	list_for_each_entry(job, &dts_io_jobs_rt, node) {
		kref_get(&job->refs);
		list_add_tail(&job->snapshot_node, &snapshot);
	}
	spin_unlock(&dts_io_jobs_lock);
	list_for_each_entry_safe(job, tmp, &snapshot, snapshot_node) {
		list_del(&job->snapshot_node);
		if (!atomic_read(&job->started)) {
			cancel_work_sync(&job->work);
			if (!atomic_read(&job->started)) {
				job->ret = -ESHUTDOWN;
				complete(&job->done);
				kref_put(&job->refs, dts_io_release);
			}
		}
		kref_put(&job->refs, dts_io_release);
	}
}

/*
 * H26: init 错误级联的有界拆除。selftest 已移到 init 的最后一步，级联失败
 * 时按构造不存在在飞 IO；此函数仍显式分档：
 *   - 无在飞 IO：等价 dts_cache_exit() 的完整拆除（destroy_workqueue 安全）；
 *   - 仍有在飞 IO（例如未来新增的早于 selftest 的 IO 路径）：取消未开始的
 *     work 后绝不排空 destroy_workqueue，拒新 IO 并把文件/wq 交给惰性回收，
 *     仅记录告警（此分支由调用顺序保证不可达，属防御）。
 */
void dts_cache_abort_init(void)
{
	dts_cache_cancel_pending();
	if (dts_cache_wq && dts_cache_flights_outstanding()) {
		if (dts_cache_file) {
			dts_cache_file_quarantined = dts_cache_file;
			WRITE_ONCE(dts_cache_file, NULL);
		}
		pr_err("dtfs_srv: cache abort_init with IO in flight: skipping destroy_workqueue (bounded teardown), workqueue leaked\n");
		dts_cache_wq = NULL;	/* do not destroy: it would drain forever */
		return;
	}
	dts_cache_exit();
}


static void dts_io_release(struct kref *refs)
{
	struct dts_io_job *job = container_of(refs, struct dts_io_job, refs);

	spin_lock(&dts_io_jobs_lock);
	list_del(&job->node);
	spin_unlock(&dts_io_jobs_lock);
	if (job->owned)
		free_pages_exact(job->owned, PAGE_ALIGN(job->len));
	if (job->file)
		fput(job->file);
	dts_flight_put(job->off, job->len);
	/* The module reference taken at submit keeps rmmod honest while any IO
	 * is outstanding: unloading a truly hung disk fails with EBUSY instead
	 * of blocking forever in destroy_workqueue. */
	module_put(THIS_MODULE);
	kfree(job);
}

static int dts_cache_do_io(struct dts_io_job *job)
{
	struct file *f = READ_ONCE(dts_cache_file) ? job->file : NULL;
	loff_t pos = job->off;
	ssize_t done;

	if (!f)
		return -ENODEV;
	if (WARN_ON_ONCE(job->off % DTS_CACHE_BASE_OFFSET ||
			 job->len == 0 || job->len > DTS_CACHE_MAX_IO ||
			 job->len % DTS_CACHE_BASE_OFFSET ||
			 !IS_ALIGNED((unsigned long)job->owned, DTS_CACHE_BASE_OFFSET)))
		return -EINVAL;

	if (job->write) {
		unsigned int fault_after = READ_ONCE(dts_cache_fault_after);

		if (fault_after &&
		    atomic64_inc_return(&dts_cache_fault_writes) >
			    (s64)fault_after) {
			atomic64_inc(&dts_cache_errors);
			return -EIO;
		}
		dts_host_bw_pace_disk(job->len);
		done = kernel_write(f, job->owned, job->len, &pos);
		atomic64_inc(&dts_cache_writes);
		atomic64_add(job->len, &dts_cache_write_bytes);
	} else {
		dts_host_bw_pace_disk(job->len);
		done = kernel_read(f, job->owned, job->len, &pos);
		atomic64_inc(&dts_cache_reads);
		atomic64_add(done > 0 ? done : 0, &dts_cache_read_bytes);
	}

	if (done < 0)
		return (int)done;
	if (done != job->len)
		return -EIO;
	return 0;
}

static void dts_cache_io_work(struct work_struct *work)
{
	struct dts_io_job *job = container_of(work, struct dts_io_job, work);

	/* Must be the very first statement: the bounded teardown path only
	 * cancels works that provably never started (H26). */
	atomic_set(&job->started, 1);
	job->ret = dts_cache_do_io(job);
	if (job->ret)
		atomic64_inc(&dts_cache_errors);
	complete(&job->done);
	kref_put(&job->refs, dts_io_release);
}

/*
 * Submit one bounded IO and wait at most cache_io_timeout_ms.  The cache layer
 * owns the buffer the worker touches (job->owned): a write copies the caller's
 * bytes in before queueing, and a read copies the result back to the caller
 * only after the completion fired within the timeout.  On timeout the caller
 * never touches the buffer again; the worker owns the remaining reference,
 * frees the owned buffer when the (possibly still stuck) IO returns and drops
 * the module reference.  The slot stays registered as in flight until then,
 * so dts_cache_free() cannot recycle it under the late IO (C1).
 */
static int dts_cache_submit(bool write, u64 off, const void *wbuf, void *rbuf,
			    u32 len)
{
	struct file *f;
	struct dts_io_job *job;
	unsigned long remaining;
	int ret;

	f = READ_ONCE(dts_cache_file);
	if (!f)
		return -ENODEV;
	/* O_DIRECT requires block-aligned lengths; chunk store lengths are
	 * extent-granular (4 KiB .. 1 MiB), so a caller passing anything else is
	 * a bug rather than a disk error. */
	if (!len || len > DTS_CACHE_MAX_IO || len % DTS_CACHE_BASE_OFFSET)
		return -EINVAL;

	job = kzalloc(sizeof(*job), GFP_KERNEL);
	if (!job)
		return -ENOMEM;
	job->owned = alloc_pages_exact(PAGE_ALIGN(len),
				       GFP_KERNEL | __GFP_NOWARN);
	if (!job->owned) {
		kfree(job);
		return -ENOMEM;
	}
	ret = dts_flight_get(off, len);
	if (ret) {
		free_pages_exact(job->owned, PAGE_ALIGN(len));
		kfree(job);
		return ret;
	}
	job->file = get_file(f);
	INIT_WORK(&job->work, dts_cache_io_work);
	init_completion(&job->done);
	kref_init(&job->refs);
	atomic_set(&job->started, 0);
	spin_lock(&dts_io_jobs_lock);
	list_add_tail(&job->node, &dts_io_jobs_rt);
	spin_unlock(&dts_io_jobs_lock);
	job->write = write;
	job->off = off;
	job->len = len;
	if (write && wbuf)
		memcpy(job->owned, wbuf, len);
	__module_get(THIS_MODULE);

	kref_get(&job->refs);	/* worker reference */
	if (!queue_work(dts_cache_wq, &job->work)) {
		kref_put(&job->refs, dts_io_release);
		kref_put(&job->refs, dts_io_release);
		return -EIO;
	}

	remaining = wait_for_completion_timeout(&job->done,
						msecs_to_jiffies(dts_cache_io_timeout_ms));
	if (!remaining) {
		atomic64_inc(&dts_cache_timeouts);
		/* The worker still owns its reference, the completion and the
		 * owned buffer; the caller's rbuf is never written after this. */
		kref_put(&job->refs, dts_io_release);
		return -ETIMEDOUT;
	}
	ret = job->ret;
	if (!ret && !write && rbuf)
		memcpy(rbuf, job->owned, len);
	kref_put(&job->refs, dts_io_release);
	return ret;
}

static int dts_cache_open(void)
{
	struct kstatfs st;
	struct path path;
	u64 available, existing;
	loff_t size;
	int ret;

	if (!dts_cache_bytes) {
		pr_info("dtfs_srv: local cache disabled (cache_bytes=0)\n");
		return 0;
	}
	if (!dts_cache_dir[0]) {
		pr_err("dtfs_srv: cache_bytes set without cache_dir\n");
		return -EINVAL;
	}
	if (dts_cache_dir[0] != '/') {
		pr_err("dtfs_srv: cache_dir must be absolute: %s\n", dts_cache_dir);
		return -EINVAL;
	}
	if (dts_cache_bytes < DTS_CACHE_MAX_IO ||
	    dts_cache_bytes > (u64)ULONG_MAX) {
		pr_err("dtfs_srv: cache_bytes out of range: %lu\n", dts_cache_bytes);
		return -EINVAL;
	}
	if (dts_cache_workers < 1 || dts_cache_workers > 8) {
		pr_err("dtfs_srv: cache_writeback_workers must be 1..8\n");
		return -EINVAL;
	}
	if (dts_cache_gate_threshold < 1 || dts_cache_gate_threshold > 64) {
		pr_err("dtfs_srv: cache_gate_fail_threshold must be 1..64\n");
		return -EINVAL;
	}
	if (dts_cache_gate_cooldown < 100 || dts_cache_gate_cooldown > 600000) {
		pr_err("dtfs_srv: cache_gate_cooldown_ms must be 100..600000\n");
		return -EINVAL;
	}
	if (dts_cache_io_timeout_ms < 100 || dts_cache_io_timeout_ms > 600000) {
		pr_err("dtfs_srv: cache_io_timeout_ms must be 100..600000\n");
		return -EINVAL;
	}

	ret = kern_path(dts_cache_dir, LOOKUP_FOLLOW, &path);
	if (ret) {
		pr_err("dtfs_srv: cache_dir unavailable (%d): %s (create it before loading)\n",
		       ret, dts_cache_dir);
		return ret;
	}
	if (!d_is_dir(path.dentry)) {
		path_put(&path);
		pr_err("dtfs_srv: cache_dir is not a directory: %s\n", dts_cache_dir);
		return -ENOTDIR;
	}
	ret = vfs_statfs(&path, &st);
	path_put(&path);
	if (ret) {
		pr_err("dtfs_srv: statfs failed (%d) for %s\n", ret, dts_cache_dir);
		return ret;
	}
	available = (u64)st.f_bavail * (u64)st.f_bsize;

	ret = snprintf(dts_cache_path, sizeof(dts_cache_path), "%s/chunks.bin",
		       dts_cache_dir);
	if (ret < 0 || ret >= sizeof(dts_cache_path)) {
		pr_err("dtfs_srv: cache path too long\n");
		return -ENAMETOOLONG;
	}

	dts_cache_file = filp_open(dts_cache_path,
				   O_RDWR | O_CREAT | O_LARGEFILE | O_DIRECT, 0600);
	if (IS_ERR(dts_cache_file)) {
		ret = PTR_ERR(dts_cache_file);
		dts_cache_file = NULL;
		pr_err("dtfs_srv: open %s failed: %d\n", dts_cache_path, ret);
		return ret;
	}

	/*
	 * A reload reuses the preallocated sparse file on purpose (the 800G
	 * fallocate is not repeated every module load), so space the file
	 * already holds counts towards the budget check.  Without this, the
	 * second insmod on the same disk saw only the remaining free space and
	 * was rejected with ENOSPC.
	 */
	size = i_size_read(file_inode(dts_cache_file));
	existing = size > 0 ? (u64)size : 0;
	if (available + min_t(u64, existing, (u64)dts_cache_bytes) <
	    (u64)dts_cache_bytes + dts_cache_min_free) {
		pr_err("dtfs_srv: cache budget %lu + min_free %lu exceeds available %llu (existing %llu)\n",
		       dts_cache_bytes, dts_cache_min_free, available, existing);
		ret = -ENOSPC;
		goto fail_file;
	}

	dts_cache_pool = gen_pool_create(DTS_CACHE_MIN_ORDER, NUMA_NO_NODE);
	if (!dts_cache_pool) {
		ret = -ENOMEM;
		goto fail_file;
	}
	ret = gen_pool_add(dts_cache_pool, DTS_CACHE_BASE_OFFSET,
			   dts_cache_bytes - DTS_CACHE_BASE_OFFSET, NUMA_NO_NODE);
	if (ret) {
		pr_err("dtfs_srv: gen_pool_add failed: %d\n", ret);
		goto fail_pool;
	}

	if (size < (loff_t)dts_cache_bytes) {
		ret = vfs_fallocate(dts_cache_file, 0, 0, dts_cache_bytes);
		if (ret) {
			pr_err("dtfs_srv: fallocate %llu failed: %d\n",
			       (u64)dts_cache_bytes, ret);
			goto fail_pool;
		}
	}

	dts_cache_wq = alloc_workqueue(DTS_CACHE_IO_NAME,
				       WQ_UNBOUND | WQ_MEM_RECLAIM,
				       dts_cache_workers);
	if (!dts_cache_wq) {
		ret = -ENOMEM;
		goto fail_pool;
	}

	pr_info("dtfs_srv: local cache enabled: path=%s bytes=%lu min_free=%lu index_bytes=%lu workers=%u io_timeout_ms=%u\n",
		dts_cache_path, dts_cache_bytes, dts_cache_min_free,
		dts_cache_index_bytes, dts_cache_workers, dts_cache_io_timeout_ms);
	return 0;

fail_pool:
	if (dts_cache_pool) {
		gen_pool_destroy(dts_cache_pool);
		dts_cache_pool = NULL;
	}
fail_file:
	filp_close(dts_cache_file, NULL);
	dts_cache_file = NULL;
	return ret;
}

int dts_cache_init(void)
{
	int ret;

	atomic64_set(&dts_cache_used_bytes, 0);
	atomic64_set(&dts_cache_chunk_count, 0);
	atomic64_set(&dts_cache_errors, 0);
	atomic64_set(&dts_cache_timeouts, 0);
	atomic64_set(&dts_cache_index_used, 0);
	atomic64_set(&dts_cache_gate_trips, 0);
	atomic64_set(&dts_cache_gate_probe_ok, 0);
	atomic64_set(&dts_cache_gate_probe_fail, 0);
	atomic64_set(&dts_cache_fault_writes, 0);
	spin_lock_init(&dts_cache_gate_lock);
	dts_cache_gated = false;
	dts_cache_gate_streak = 0;
	dts_cache_gate_reopen = 0;
	dts_cache_gate_probe = false;
	ret = dts_cache_open();
	if (ret)
		return ret;
	return 0;
}

/* H26：selftest 移到模块 init 的最后一步（dtfs_srv_init 末尾调用），
 * 使任何"selftest 之后"的 init 失败在按构造不存在在飞 IO 的前提下进入
 * 有界拆除（dts_cache_abort_init）。selftest 撞挂死盘（有在飞 IO）时保持
 * 原软停用语义：缓存禁用、模块纯内存继续，拆除交给 rmmod 侧的模块引用
 * 保护。 */
int dts_cache_finalize_init(void)
{
	int ret;

	if (dts_cache_file && dts_cache_run_selftest) {
		ret = dts_cache_selftest();
		if (ret) {
			pr_err("dtfs_srv: cache self-test FAILED: %d\n", ret);
			if (dts_cache_flights_outstanding()) {
				dts_cache_file_quarantined = dts_cache_file;
				WRITE_ONCE(dts_cache_file, NULL);
				pr_err("dtfs_srv: cache self-test IO still in flight; cache disabled (memory-only), teardown deferred to rmmod\n");
				return 0;
			}
			/* 无在飞 IO：交回 init 级联，由 dts_cache_abort_init()
			 * 完整拆除（destroy_workqueue 此时安全）。 */
			return ret;
		}
		pr_info("dtfs_srv: cache self-test PASS\n");
	}
	if (READ_ONCE(dts_cache_test_fail_finalize)) {
		pr_err("dtfs_srv: test-only cache init failure injected after self-test\n");
		return -EIO;
	}
	return 0;
}

void dts_cache_exit(void)
{
	/*
	 * Every submitted IO holds a module reference until its job releases
	 * (dts_io_release), so this point is only reachable once no IO is
	 * outstanding; destroy_workqueue() here cannot block forever on a hung
	 * disk (C1: rmmod on a dead disk now fails with EBUSY instead).
	 */
	if (dts_cache_wq) {
		destroy_workqueue(dts_cache_wq);
		dts_cache_wq = NULL;
	}
	if (dts_cache_file) {
		filp_close(dts_cache_file, NULL);
		dts_cache_file = NULL;
	}
	/* Soft-disable 后的惰性回收（C1）：到这里必然没有在飞 IO（在飞 job
	 * 持模块引用使 rmmod EBUSY），可以安全关闭隔离文件。 */
	if (dts_cache_file_quarantined) {
		filp_close(dts_cache_file_quarantined, NULL);
		dts_cache_file_quarantined = NULL;
	}
	if (dts_cache_pool) {
		gen_pool_destroy(dts_cache_pool);
		dts_cache_pool = NULL;
	}
	if (dts_cache_path[0]) {
		pr_info("dtfs_srv: local cache released (used=%lld chunks=%lld)\n",
			(long long)atomic64_read(&dts_cache_used_bytes),
			(long long)atomic64_read(&dts_cache_chunk_count));
		dts_cache_path[0] = '\0';
	}
}

bool dts_cache_enabled(void)
{
	return READ_ONCE(dts_cache_file) != NULL;
}

unsigned int dts_cache_writeback_workers(void)
{
	return dts_cache_workers;
}

int dts_cache_alloc(u32 len, u64 *off)
{
	unsigned long addr;
	u32 size;

	if (!off || !len || len > DTS_CACHE_MAX_IO)
		return -EINVAL;
	if (!READ_ONCE(dts_cache_pool))
		return -ENODEV;
	size = round_up(len, DTS_CACHE_BASE_OFFSET);
	addr = gen_pool_alloc(dts_cache_pool, size);
	if (!addr)
		return -ENOSPC;
	*off = addr;
	atomic64_add(size, &dts_cache_used_bytes);
	atomic64_inc(&dts_cache_chunk_count);
	return 0;
}

static void dts_cache_free_now(u64 off, u32 len)
{
	u32 size;

	if (!READ_ONCE(dts_cache_pool) || !len || len > DTS_CACHE_MAX_IO ||
	    off < DTS_CACHE_BASE_OFFSET)
		return;
	size = round_up(len, DTS_CACHE_BASE_OFFSET);
	gen_pool_free(dts_cache_pool, (unsigned long)off, size);
	atomic64_sub(size, &dts_cache_used_bytes);
	atomic64_dec(&dts_cache_chunk_count);
}

void dts_cache_free(u64 off, u32 len)
{
	struct dts_flight *f;
	struct dts_deferred_free *d;

	if (!READ_ONCE(dts_cache_pool) || !len || len > DTS_CACHE_MAX_IO ||
	    off < DTS_CACHE_BASE_OFFSET)
		return;
	/*
	 * A slot range that still has IO in flight (possible only after a
	 * caller-side timeout) is not handed back to the allocator yet: the
	 * worker may still be reading or writing those bytes, and recycling the
	 * slot would let a new chunk's data be overwritten by the late IO (C1).
	 * The deferred free runs when the last overlapping job releases.
	 */
	mutex_lock(&dts_flight_lock);
	list_for_each_entry(f, &dts_flight_list, node) {
		if (!dts_range_overlaps(off, round_up(len, DTS_CACHE_BASE_OFFSET),
					f->off, f->len))
			continue;
		d = kmalloc(sizeof(*d), GFP_KERNEL);
		if (d) {
			d->off = off;
			d->len = len;
			list_add_tail(&d->node, &dts_deferred_free_list);
		} else {
			/* Cannot defer safely: leak the slot instead of reusing a
			 * range that an interrupted IO may still touch. */
			pr_warn_ratelimited("dtfs_srv: cache slot %llu leaked (no memory to defer free)\n",
					    off);
		}
		mutex_unlock(&dts_flight_lock);
		return;
	}
	mutex_unlock(&dts_flight_lock);
	dts_cache_free_now(off, len);
}

/* ---------------- disk health gate ---------------- */

bool dts_cache_disk_accepting(void)
{
	bool ok;

	if (!READ_ONCE(dts_cache_file))
		return false;
	spin_lock(&dts_cache_gate_lock);
	ok = !dts_cache_gated;
	spin_unlock(&dts_cache_gate_lock);
	return ok;
}

bool dts_cache_wb_admit(void)
{
	bool ok = false;

	if (!READ_ONCE(dts_cache_file))
		return false;
	spin_lock(&dts_cache_gate_lock);
	if (!dts_cache_gated) {
		ok = true;
	} else if (!dts_cache_gate_probe &&
		   time_after_eq(jiffies, dts_cache_gate_reopen)) {
		/* Cooldown elapsed: this attempt becomes the single probe. */
		dts_cache_gate_probe = true;
		ok = true;
	}
	spin_unlock(&dts_cache_gate_lock);
	return ok;
}

void dts_cache_wb_result(int io_ret)
{
	spin_lock(&dts_cache_gate_lock);
	if (!io_ret) {
		dts_cache_gate_streak = 0;
		if (dts_cache_gate_probe) {
			dts_cache_gate_probe = false;
			if (dts_cache_gated) {
				dts_cache_gated = false;
				atomic64_inc(&dts_cache_gate_probe_ok);
			}
		}
	} else if (dts_cache_gate_probe) {
		dts_cache_gate_probe = false;
		atomic64_inc(&dts_cache_gate_probe_fail);
		dts_cache_gate_reopen =
			jiffies + msecs_to_jiffies(dts_cache_gate_cooldown);
	} else if (!dts_cache_gated) {
		dts_cache_gate_streak++;
		if (dts_cache_gate_streak >= dts_cache_gate_threshold) {
			dts_cache_gated = true;
			dts_cache_gate_reopen =
				jiffies +
				msecs_to_jiffies(dts_cache_gate_cooldown);
			atomic64_inc(&dts_cache_gate_trips);
		}
	} else {
		/* An IO admitted before the gate tripped failed too: keep the
		 * lane closed and restart the cooldown. */
		dts_cache_gate_reopen =
			jiffies + msecs_to_jiffies(dts_cache_gate_cooldown);
	}
	spin_unlock(&dts_cache_gate_lock);
}

void dts_cache_wb_skipped(void)
{
	spin_lock(&dts_cache_gate_lock);
	/* Only relevant when the admitted job owned the probe slot. */
	dts_cache_gate_probe = false;
	spin_unlock(&dts_cache_gate_lock);
}

unsigned int dts_cache_gate_cooldown_ms(void)
{
	return dts_cache_gate_cooldown;
}

/* ---------------- descriptor/index budget ---------------- */

int dts_cache_index_reserve(u64 bytes)
{
	if (!dts_cache_index_bytes)
		return 0;
	if (!dts_cache_enabled())
		return 0;
	if (atomic64_add_return(bytes, &dts_cache_index_used) >
	    (s64)dts_cache_index_bytes) {
		atomic64_sub(bytes, &dts_cache_index_used);
		return -EBUSY;
	}
	return 0;
}

void dts_cache_index_release(u64 bytes)
{
	if (!dts_cache_index_bytes || !dts_cache_enabled())
		return;
	atomic64_sub(bytes, &dts_cache_index_used);
}

int dts_cache_pwrite(u64 off, const void *buf, u32 len)
{
	if (!buf)
		return -EINVAL;
	return dts_cache_submit(true, off, buf, NULL, len);
}

int dts_cache_pread(u64 off, void *buf, u32 len)
{
	if (!buf)
		return -EINVAL;
	return dts_cache_submit(false, off, NULL, buf, len);
}

void dts_cache_stats(struct dts_cache_stats *out)
{
	if (!out)
		return;
	memset(out, 0, sizeof(*out));
	out->capacity_bytes = dts_cache_bytes;
	out->used_bytes = atomic64_read(&dts_cache_used_bytes);
	out->free_bytes = out->capacity_bytes > out->used_bytes ?
			  out->capacity_bytes - out->used_bytes : 0;
	out->chunks = atomic64_read(&dts_cache_chunk_count);
	out->reads = atomic64_read(&dts_cache_reads);
	out->writes = atomic64_read(&dts_cache_writes);
	out->read_bytes = atomic64_read(&dts_cache_read_bytes);
	out->write_bytes = atomic64_read(&dts_cache_write_bytes);
	out->errors = atomic64_read(&dts_cache_errors);
	out->timeouts = atomic64_read(&dts_cache_timeouts);
	out->index_cap_bytes = dts_cache_index_bytes;
	out->index_used_bytes = atomic64_read(&dts_cache_index_used);
	spin_lock(&dts_cache_gate_lock);
	out->gated = dts_cache_gated;
	spin_unlock(&dts_cache_gate_lock);
	out->gate_trips = atomic64_read(&dts_cache_gate_trips);
	out->gate_probe_ok = atomic64_read(&dts_cache_gate_probe_ok);
	out->gate_probe_failures = atomic64_read(&dts_cache_gate_probe_fail);
}

static u8 dts_cache_pattern(u32 i, u32 seed)
{
	return (u8)((i * 131U + seed * 17U + (i >> 8)) & 0xff);
}

static int dts_cache_selftest_one(u32 len, u32 seed)
{
	const u32 rd_alloc = PAGE_ALIGN(len) + PAGE_SIZE;
	void *wr = NULL;
	void *rd = NULL;
	u8 *unaligned;
	u64 off = 0;
	u32 i;
	int ret;

	wr = alloc_pages_exact(PAGE_ALIGN(len), GFP_KERNEL | __GFP_NOWARN);
	rd = alloc_pages_exact(rd_alloc, GFP_KERNEL | __GFP_NOWARN);
	if (!wr || !rd) {
		ret = -ENOMEM;
		goto out;
	}
	for (i = 0; i < len; i++)
		((u8 *)wr)[i] = dts_cache_pattern(i, seed);

	ret = dts_cache_alloc(len, &off);
	if (ret)
		goto out;
	ret = dts_cache_pwrite(off, wr, len);
	if (ret) {
		pr_err("dtfs_srv: cache selftest write len=%u: %d\n", len, ret);
		goto out_free;
	}
	memset(rd, 0, len);
	ret = dts_cache_pread(off, rd, len);
	if (ret) {
		pr_err("dtfs_srv: cache selftest read len=%u: %d\n", len, ret);
		goto out_free;
	}
	if (memcmp(wr, rd, len)) {
		pr_err("dtfs_srv: cache selftest data mismatch len=%u\n", len);
		ret = -EILSEQ;
		goto out_free;
	}
	/* An unaligned caller buffer with a block-aligned length exercises the
	 * bounce path without violating O_DIRECT's length requirement. */
	unaligned = (u8 *)rd + 1;
	memset(unaligned, 0, len);
	ret = dts_cache_pread(off, unaligned, len);
	if (ret) {
		pr_err("dtfs_srv: cache selftest bounce read len=%u: %d\n",
		       len, ret);
		goto out_free;
	}
	if (memcmp(wr, unaligned, len)) {
		pr_err("dtfs_srv: cache selftest bounce mismatch len=%u\n", len);
		ret = -EILSEQ;
		goto out_free;
	}
out_free:
	dts_cache_free(off, len);
	if (!ret && gen_pool_avail(dts_cache_pool) !=
	    dts_cache_bytes - DTS_CACHE_BASE_OFFSET) {
		pr_err("dtfs_srv: cache pool leak after %u-byte test (avail=%zu)\n",
		       len, gen_pool_avail(dts_cache_pool));
		ret = -EBUSY;
	}
out:
	if (wr)
		free_pages_exact(wr, PAGE_ALIGN(len));
	if (rd)
		free_pages_exact(rd, rd_alloc);
	return ret;
}

int dts_cache_selftest(void)
{
	static const u32 sizes[] = { 4096, 65536, 262144, 1U << 20 };
	u32 i;
	int ret;

	if (!dts_cache_enabled())
		return -ENODEV;
	for (i = 0; i < ARRAY_SIZE(sizes); i++) {
		ret = dts_cache_selftest_one(sizes[i], i + 1);
		if (ret) {
			pr_err("dtfs_srv: cache selftest size=%u failed: %d\n",
			       sizes[i], ret);
			return ret;
		}
	}
	return 0;
}
