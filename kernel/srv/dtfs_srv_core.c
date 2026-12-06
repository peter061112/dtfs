// SPDX-License-Identifier: GPL-2.0-only
/*
 * DTFS kernel-side FS core: namespace, metadata, handles, mounts, claims and
 * budgets.  All operations here run inside the kernel; the Rust control
 * plane configures and observes this core but owns no filesystem state.
 */
#include <linux/errno.h>
#include <linux/fcntl.h>
#include <linux/fs.h>
#include <linux/jiffies.h>
#include <linux/kernel.h>
#include <linux/log2.h>
#include <linux/module.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/stat.h>
#include <linux/string.h>
#include <linux/timekeeping.h>
#include <linux/sort.h>
#include <linux/vmalloc.h>
#include <linux/xattr.h>
#include <linux/delay.h>
#include <linux/netdevice.h>
#include <linux/ethtool.h>
#include <linux/rtnetlink.h>
#include <net/net_namespace.h>

#include "dtfs_srv.h"
#include "dtfs_srv_cache.h"
#include "dtfs_srv_usage.h"
#include "dtfs_srv_chunk.h"
#include "dtfs_srv_control.h"
#include "dtfs_srv_tree.h"

struct dtfs_srv_state dtfs_srv;

/* Immutable bootstrap parameters (M1): runtime configuration moves to
 * generic netlink in M2.  The token is loaded at module load and never
 * re-exported; it is only compared against AUTH payloads. */
unsigned int dts_param_port;
module_param_named(port, dts_param_port, uint, 0444);
MODULE_PARM_DESC(port, "DTF1 TCP listen port (0 = listener disabled)");

char *dts_param_bind_addr = "127.0.0.1";
module_param_named(bind_addr, dts_param_bind_addr, charp, 0444);
MODULE_PARM_DESC(bind_addr, "DTF1 listen IPv4 address");

/* Default 4096 concurrent DTF1 connections so high-fanout multi-client clusters
 * (100+ clients with burst/adaptive slots) never hit ECONNRESET by default. */
unsigned int dts_param_max_conns = DTS_DEFAULT_MAX_CONNS;
module_param_named(max_conns, dts_param_max_conns, uint, 0444);
MODULE_PARM_DESC(max_conns, "maximum concurrent DTF1 connections (default 4096, 1..16384)");

/* Server-allocated inode-number ceiling.  SNAPSHOT(45) captures and clones
 * copy fresh numbers from dtfs_srv.next_ino, so a 1M-file capture consumes
 * ~1M numbers and every clone capture another ~1M: the A11 snapshot/clone
 * lane (~22M numbers) loads with max_inodes=33554432.  The upper clamp
 * (2^30) stays far below the client ino-lease base at 2^40
 * (dtf1_proto.h DTFS_INO_LEASE_BASE), so the two allocators never collide.
 * The default preserves the historical hard-coded bound. */
static unsigned int dts_param_max_inodes = DTS_MAX_INODES;
module_param_named(max_inodes, dts_param_max_inodes, uint, 0444);
MODULE_PARM_DESC(max_inodes,
		 "server-allocated inode-number limit (default 1048576, 65536..1073741824)");

/* Effective, clamped ceiling resolved at namespace init. */
static u64 dts_ino_limit = DTS_MAX_INODES;

/* A01-C2: inspectable fsync/durability policy.  The kernel store is
 * memory-visible: FSYNC(18) is a success no-op, and the local disk tier is a
 * cache/staging tier with no durability authority (durable collection is the
 * Rust control plane's checkpoint job, M5).  Get-only, so the surface can
 * never disagree with behavior; /proc/dtfs-srv/stats mirrors it as
 * fsync_mode. */
static int dts_fsync_policy_get(char *buffer, const struct kernel_param *kp)
{
	return sysfs_emit(buffer, "memory\n");
}

static const struct kernel_param_ops dts_fsync_policy_ops = {
	.get = dts_fsync_policy_get,
};

module_param_cb(fsync, &dts_fsync_policy_ops, NULL, 0444);
MODULE_PARM_DESC(fsync,
		 "effective server durability policy (read-only): memory");

unsigned int dts_param_zombie_grace_ms = 120000;
module_param_named(zombie_grace_ms, dts_param_zombie_grace_ms, uint, 0644);
MODULE_PARM_DESC(zombie_grace_ms,
		 "nlink==0 inode grace before reaping in ms (0 disables)");

static unsigned long dts_param_max_bytes = 128UL << 20;
module_param_named(max_bytes, dts_param_max_bytes, ulong, 0444);
MODULE_PARM_DESC(max_bytes, "memory budget cap in bytes (pages + metadata + buffers)");

char *dts_param_auth_token;
module_param_named(auth_token, dts_param_auth_token, charp, 0400);
MODULE_PARM_DESC(auth_token, "bearer token required by AUTH (empty = accept any non-empty token)");

/* A13 H3: when the hot-upgrade arbiter is loaded, the slot registers with
 * it instead of self-registering the control plane and opening the
 * listener (the arbiter owns those and calls start()).  Auto by default;
 * 1 = require an arbiter, 0 = force standalone. */
static int dts_param_managed = -1;
module_param_named(managed, dts_param_managed, int, 0444);
MODULE_PARM_DESC(managed,
		 "arbiter-managed slot: -1 auto (default), 0 standalone, 1 require arbiter");

/* Lock-holding call sites (inode/dirent/handle allocation under ns_lock) had
 * this many ms to wait for budget: with several waiters queued behind one
 * another, the 5 s default produced lock queues past the hung-task limit.
 * Fail fast with EBUSY instead; the client retries paced. */
static unsigned int dts_param_pressure_wait_ms = 500;
module_param_named(pressure_wait_ms, dts_param_pressure_wait_ms, uint, 0644);
MODULE_PARM_DESC(pressure_wait_ms, "budget admission wait before returning EBUSY");

/* Data-path (chunk store) admission deadline.  Chunk admission runs under
 * inode->lock only (never ns_lock), so it may sleep: a full store waits for
 * a release instead of failing the writeback immediately.  The client keeps
 * its pages dirty across an EBUSY anyway; waiting here turns those retries
 * into one blocked writeback once space frees.  0 restores the historical
 * fail-fast behaviour.  Keep the default well under the 120 s hung-task
 * limit. */
static unsigned int dts_param_chunk_wait_ms = 30000;
module_param_named(chunk_wait_ms, dts_param_chunk_wait_ms, uint, 0644);
MODULE_PARM_DESC(chunk_wait_ms,
		 "chunk-store budget wait before EBUSY (default 30000, 0 = fail fast)");

/* L3 回归设施：vm-srv 冒烟用它暴露 /proc/dtfs-srv/drop_conns（强制关闭现存
 * 客户端连接、保留 listener，逼客户端在 kworker 等非挂载上下文重连并重发
 * AUTH）。默认关闭，生产加载不暴露任何强制断连接口。 */
static bool dts_param_test_hooks;
module_param_named(test_hooks, dts_param_test_hooks, bool, 0444);
MODULE_PARM_DESC(test_hooks,
		 "expose destructive test-only proc hooks (/proc/dtfs-srv/drop_conns); default off");

/* W3 host-wide <=80% aggregate bandwidth cap across DTF1 server connections
 * and local cache-disk IO.  Control-plane opcodes stay exempt. */
static unsigned int dts_param_host_max_bw_percent = 80;
module_param_named(host_max_bw_percent, dts_param_host_max_bw_percent, uint, 0644);
MODULE_PARM_DESC(host_max_bw_percent,
		 "host aggregate bandwidth ceiling in percent of link/disk baseline (1..100, default 80)");

static unsigned int dts_param_host_link_mbps;
module_param_named(host_link_mbps, dts_param_host_link_mbps, uint, 0644);
MODULE_PARM_DESC(host_link_mbps,
		 "explicit host link baseline in Mbit/s (0=auto-detect via ethtool / vCPU tier)");

static unsigned int dts_param_host_disk_mbps = 24000;
module_param_named(host_disk_mbps, dts_param_host_disk_mbps, uint, 0644);
MODULE_PARM_DESC(host_disk_mbps,
		 "host aggregate local-disk IO baseline in Mbit/s (default 24000 = 3000 MB/s)");

struct dts_host_bw_state {
	atomic64_t rx_tat_ns;
	atomic64_t tx_tat_ns;
	atomic64_t lo_rx_tat_ns;
	atomic64_t lo_tx_tat_ns;
	atomic64_t disk_tat_ns;
	atomic64_t detected_mbps;
	atomic64_t sample_jiffies;
	atomic64_t rx_bytes;
	atomic64_t tx_bytes;
	atomic64_t disk_bytes;
	atomic64_t throttle_waits;
	atomic64_t throttle_ns;
};
static struct dts_host_bw_state dts_host_bw;

static u64 dts_vcpu_fallback_mbps(void)
{
	unsigned int cpus = num_online_cpus();

	if (cpus >= 32U)
		return 25000ULL;
	if (cpus >= 16U)
		return 15000ULL;
	return 10000ULL;
}

static u64 dts_detect_link_mbps(bool may_lock_rtnl)
{
	s64 cached = atomic64_read(&dts_host_bw.detected_mbps);
	s64 last = atomic64_read(&dts_host_bw.sample_jiffies);
	struct net_device *dev;
	u32 best = 0;
	bool locked = false;

	if (cached > 0 && last &&
	    time_before(jiffies, (unsigned long)last + 30 * HZ))
		return (u64)cached;
	if (may_lock_rtnl) {
		rtnl_lock();
		locked = true;
	} else if (rtnl_trylock()) {
		locked = true;
	}
	if (locked) {
		for_each_netdev(&init_net, dev) {
			struct ethtool_link_ksettings ks;

			if ((dev->flags & IFF_LOOPBACK) ||
			    !(dev->flags & IFF_UP))
				continue;
			memset(&ks, 0, sizeof(ks));
			if (!__ethtool_get_link_ksettings(dev, &ks) &&
			    ks.base.speed > 0 &&
			    ks.base.speed < 1000000U &&
			    ks.base.speed > best)
				best = ks.base.speed;
		}
		rtnl_unlock();
	}
	if (!best)
		best = (u32)(cached > 0 ? cached : dts_vcpu_fallback_mbps());
	atomic64_set(&dts_host_bw.detected_mbps, (s64)best);
	atomic64_set(&dts_host_bw.sample_jiffies, (s64)jiffies);
	return best;
}

static u64 dts_host_bw_effective_bps(bool is_disk, bool is_loopback)
{
	u64 pct = clamp_t(unsigned int, READ_ONCE(dts_param_host_max_bw_percent),
			  1U, 100U);
	u64 mbps;

	if (is_disk) {
		mbps = READ_ONCE(dts_param_host_disk_mbps);
		if (!mbps)
			mbps = 24000ULL;
	} else {
		mbps = READ_ONCE(dts_param_host_link_mbps);
		if (!mbps)
			mbps = is_loopback ? 50000ULL :
					     dts_detect_link_mbps(false);
	}
	return div64_u64(mbps * 1000000ULL * pct, 100ULL);
}

static void dts_host_bw_pace(atomic64_t *tat_slot, atomic64_t *byte_cnt,
			     size_t bytes, bool is_disk, bool is_loopback)
{
	u64 rate_bps, dur_ns, burst_ns, now, tat, wait_ns, slept_ns = 0;
	s64 raw;

	if (!bytes)
		return;
	atomic64_add((s64)bytes, byte_cnt);
	rate_bps = dts_host_bw_effective_bps(is_disk, is_loopback);
	if (!rate_bps)
		return;
	dur_ns = div64_u64((u64)bytes * 8ULL * NSEC_PER_SEC, rate_bps);
	if (!dur_ns)
		dur_ns = 1ULL;
	burst_ns = min_t(u64, 25ULL * NSEC_PER_MSEC,
			 max_t(u64, dur_ns, 4ULL * NSEC_PER_MSEC));
	for (;;) {
		now = ktime_get_ns();
		raw = atomic64_read(tat_slot);
		tat = raw < (s64)now ? now : (u64)raw;
		if (tat - now <= burst_ns) {
			if (atomic64_cmpxchg(tat_slot, raw,
					     (s64)(tat + dur_ns)) == raw)
				break;
			continue;
		}
		if (kthread_should_stop() || fatal_signal_pending(current) ||
		    atomic_read(&dtfs_srv.park_requested) ||
		    atomic_read(&dtfs_srv.park_stop))
			break;
		wait_ns = min_t(u64, tat - burst_ns - now, 10ULL * NSEC_PER_MSEC);
		if (!slept_ns)
			atomic64_inc(&dts_host_bw.throttle_waits);
		usleep_range(max_t(unsigned long, 50UL,
				   (unsigned long)(wait_ns / 1000ULL)),
			     max_t(unsigned long, 100UL,
				   (unsigned long)(wait_ns / 1000ULL) + 100UL));
		slept_ns += wait_ns;
	}
	if (slept_ns)
		atomic64_add((s64)slept_ns, &dts_host_bw.throttle_ns);
}

void dts_host_bw_pace_rx(size_t bytes, bool is_loopback)
{
	atomic64_t *tat = (is_loopback && !READ_ONCE(dts_param_host_link_mbps)) ?
			  &dts_host_bw.lo_rx_tat_ns : &dts_host_bw.rx_tat_ns;

	dts_host_bw_pace(tat, &dts_host_bw.rx_bytes, bytes, false, is_loopback);
}

void dts_host_bw_pace_tx(size_t bytes, bool is_loopback)
{
	atomic64_t *tat = (is_loopback && !READ_ONCE(dts_param_host_link_mbps)) ?
			  &dts_host_bw.lo_tx_tat_ns : &dts_host_bw.tx_tat_ns;

	dts_host_bw_pace(tat, &dts_host_bw.tx_bytes, bytes, false, is_loopback);
}

void dts_host_bw_pace_disk(size_t bytes)
{
	dts_host_bw_pace(&dts_host_bw.disk_tat_ns, &dts_host_bw.disk_bytes,
			 bytes, true, false);
}

bool dts_test_hooks(void)
{
	return dts_param_test_hooks;
}

unsigned int dts_budget_data_wait_ms(void)
{
	return READ_ONCE(dts_param_chunk_wait_ms);
}

static struct delayed_work dts_lease_work;

static void dts_lease_fn(struct work_struct *work)
{
	dts_mounts_expire();
	queue_delayed_work(system_unbound_wq, &dts_lease_work,
			   msecs_to_jiffies(10000));
}

/* ---------------- budget ---------------- */

static void dts_budget_note_peak(u64 used)
{
	u64 peak = atomic64_read(&dtfs_srv.stats.mem_peak);

	while (used > peak) {
		u64 prev = atomic64_cmpxchg(&dtfs_srv.stats.mem_peak, peak, used);

		if (prev == peak)
			break;
		peak = prev;
	}
}

DEFINE_PER_CPU(struct dts_bp_ctx, dts_bp_ctx);

int dts_budget_reserve_timeout(u64 bytes, unsigned int timeout_ms)
{
	unsigned long deadline = jiffies + msecs_to_jiffies(timeout_ms);

	for (;;) {
		u64 used = atomic64_add_return(bytes, &dtfs_srv.used_bytes);

		if (used <= dtfs_srv.cap_bytes) {
			dts_budget_note_peak(used);
			return 0;
		}
		atomic64_sub(bytes, &dtfs_srv.used_bytes);
		atomic64_inc(&dtfs_srv.stats.budget_waits);
		/* timeout 0 must not sleep at all: the deadline check below is
		 * strict (>), so the first pass would otherwise fall into the
		 * 25 ms wait_event quantum — under inode->lock at the chunk
		 * store, which is exactly the hold this path must avoid. */
		if (!timeout_ms) {
			atomic64_inc(&dtfs_srv.stats.budget_timeouts);
			pr_warn_ratelimited("dtfs_srv: budget exhausted: used=%lld cap=%llu need=%llu op=%u target=%llu\n",
					    atomic64_read(&dtfs_srv.used_bytes),
					    dtfs_srv.cap_bytes, bytes,
					    dts_bp_op(), dts_bp_target());
			return -EBUSY;
		}
		if (time_after(jiffies, deadline)) {
			atomic64_inc(&dtfs_srv.stats.budget_timeouts);
			pr_warn_ratelimited("dtfs_srv: budget exhausted: used=%lld cap=%llu need=%llu op=%u target=%llu\n",
					    atomic64_read(&dtfs_srv.used_bytes),
					    dtfs_srv.cap_bytes, bytes,
					    dts_bp_op(), dts_bp_target());
			return -EBUSY;
		}
		if (wait_event_interruptible_timeout(dtfs_srv.budget_wait,
				atomic64_read(&dtfs_srv.used_bytes) + bytes <= dtfs_srv.cap_bytes ||
				time_after(jiffies, deadline),
				msecs_to_jiffies(25)) < 0)
			return -ERESTARTSYS;
	}
}

/*
 * Non-accounting probe for eviction-driven retry loops: unlike
 * dts_budget_reserve_timeout(), a failure does not bump budget_waits or
 * budget_timeouts.  The chunk store records exactly one timeout at its
 * deadline so the counters keep meaning "wait abandoned", not "probe".
 */
int dts_budget_try_reserve(u64 bytes)
{
	u64 used = atomic64_add_return(bytes, &dtfs_srv.used_bytes);

	if (used <= dtfs_srv.cap_bytes) {
		dts_budget_note_peak(used);
		return 0;
	}
	atomic64_sub(bytes, &dtfs_srv.used_bytes);
	return -EBUSY;
}

int dts_budget_reserve(u64 bytes)
{
	return dts_budget_reserve_timeout(bytes, dts_param_pressure_wait_ms);
}

void dts_budget_release(u64 bytes)
{
	atomic64_sub(bytes, &dtfs_srv.used_bytes);
	wake_up_all(&dtfs_srv.budget_wait);
}

/* ---------------- inode lifetime ---------------- */

void dts_inode_put(struct dts_inode *inode)
{
	if (refcount_dec_and_test(&inode->refs))
		kfree(inode);
}

/* Erase a fully unlinked, otherwise unreferenced inode and free it now.
 * Caller holds ns_lock for writing and has established nlink==0/refs==1. */
static void dts_inode_free_now(struct dts_inode *inode)
{
	/* M5 K1: tell the export stream the inode left the table. */
	dts_export_tombstone(inode->ino, inode->generation);
	xa_erase(&dtfs_srv.inodes, inode->ino);
	dts_inode_free_data(inode);
	dts_budget_release(sizeof(*inode));
	atomic64_dec(&dtfs_srv.stats.inodes_live);
	dts_inode_put(inode);
}

/* Immediate-free variant for volatile snapshot trees (opcode 45): those
 * inodes never enter the live namespace, so the overlay reopen-by-ino grace
 * does not apply and CI expects space back at delete time.  An inode that
 * still has handles or in-flight references stays and is reaped through the
 * ordinary zombie path on its final put. */
void dts_inode_free_if_unlinked(struct dts_inode *inode)
{
	if (!inode || inode->nlink != 0 || refcount_read(&inode->refs) != 1)
		return;
	if (xa_load(&dtfs_srv.inodes, inode->ino) != inode)
		return;
	if (inode->zombie_expires)
		return;
	dts_inode_free_now(inode);
}

/* Caller holds ns_lock for writing: drop a reference and free the inode when
 * its last name and last reference are gone.  unlink/rename/close all funnel
 * through here, so an inode with nlink==0 stays in the table (and keeps
 * answering OPEN by ino) exactly as long as a handle or pin needs it. */
static void dts_reap_locked(struct dts_inode *inode)
{
	struct dts_zombie *z;

	if (!inode || inode->nlink != 0 || refcount_read(&inode->refs) != 1)
		return;
	if (xa_load(&dtfs_srv.inodes, inode->ino) != inode)
		return;
	if (inode->zombie_expires)
		return;
	if (dts_param_zombie_grace_ms && inode->ino != dtfs_srv.root_ino) {
		z = kmalloc(sizeof(*z), GFP_KERNEL);
		if (z) {
			z->ino = inode->ino;
			z->expires = jiffies +
				     msecs_to_jiffies(dts_param_zombie_grace_ms);
			inode->zombie_expires = z->expires;
			spin_lock(&dtfs_srv.zombie_lock);
			list_add_tail(&z->node, &dtfs_srv.zombies);
			atomic64_inc(&dtfs_srv.zombies_live);
			spin_unlock(&dtfs_srv.zombie_lock);
			return;
		}
	}
	dts_inode_free_now(inode);
}

void dts_inode_put_locked(struct dts_inode *inode)
{
	if (!inode)
		return;
	if (refcount_dec_and_test(&inode->refs)) {
		kfree(inode);
		return;
	}
	dts_reap_locked(inode);
}

void dts_put(struct dts_inode *inode)
{
	if (!inode || IS_ERR(inode))
		return;
	down_read(&dtfs_srv.ns_lock);
	if (inode->nlink != 0 && refcount_dec_not_one(&inode->refs)) {
		up_read(&dtfs_srv.ns_lock);
		atomic64_inc(&dtfs_srv.stats.inode_put_fast);
		return;
	}
	up_read(&dtfs_srv.ns_lock);
	atomic64_inc(&dtfs_srv.stats.inode_put_slow);
	down_write(&dtfs_srv.ns_lock);
	dts_inode_put_locked(inode);
	up_write(&dtfs_srv.ns_lock);
}

void dts_put2(struct dts_inode *a, struct dts_inode *b)
{
	bool need_a = false, need_b = false;
	u64 fast = 0;

	if (a && IS_ERR(a))
		a = NULL;
	if (b && IS_ERR(b))
		b = NULL;
	if (!a && !b)
		return;
	down_read(&dtfs_srv.ns_lock);
	if (a) {
		if (a->nlink != 0 && refcount_dec_not_one(&a->refs))
			fast++;
		else
			need_a = true;
	}
	if (b) {
		if (b->nlink != 0 && refcount_dec_not_one(&b->refs))
			fast++;
		else
			need_b = true;
	}
	up_read(&dtfs_srv.ns_lock);
	if (fast)
		atomic64_add(fast, &dtfs_srv.stats.inode_put_fast);
	if (!need_a && !need_b)
		return;
	atomic64_add((need_a ? 1 : 0) + (need_b ? 1 : 0),
		     &dtfs_srv.stats.inode_put_slow);
	down_write(&dtfs_srv.ns_lock);
	if (need_a)
		dts_inode_put_locked(a);
	if (need_b)
		dts_inode_put_locked(b);
	up_write(&dtfs_srv.ns_lock);
}

struct dts_inode *dts_inode_get_locked(u64 ino)
{
	struct dts_inode *inode = xa_load(&dtfs_srv.inodes, ino);

	if (inode)
		refcount_inc(&inode->refs);
	return inode;
}

struct dts_inode *dts_inode_get(u64 ino)
{
	struct dts_inode *inode;

	down_read(&dtfs_srv.ns_lock);
	inode = dts_inode_get_locked(ino);
	up_read(&dtfs_srv.ns_lock);
	return inode;
}

void dts_inode_touch(struct dts_inode *inode, bool mtime)
{
	struct timespec64 now;

	ktime_get_real_ts64(&now);
	mutex_lock(&inode->lock);
	inode->ctime_ns = timespec64_to_ns(&now);
	if (mtime)
		inode->mtime_ns = inode->ctime_ns;
	mutex_unlock(&inode->lock);
	/* M5 K1: universal mutation notifier for the export dirty set. */
	dts_export_mark(inode);
}

void dts_stat_fill(struct dtfs_stat *stat, const struct dts_inode *inode)
{
	memset(stat, 0, sizeof(*stat));
	stat->ino = cpu_to_be64(inode->ino);
	stat->size = cpu_to_be64(inode->size);
	stat->atime_ns = cpu_to_be64(inode->atime_ns);
	stat->mtime_ns = cpu_to_be64(inode->mtime_ns);
	stat->ctime_ns = cpu_to_be64(inode->ctime_ns);
	stat->mode = cpu_to_be32(inode->mode & 07777);
	stat->uid = cpu_to_be32(inode->uid);
	stat->gid = cpu_to_be32(inode->gid);
	stat->nlink = cpu_to_be32(inode->nlink);
	stat->kind = cpu_to_be32(inode->kind);
	stat->rdev = cpu_to_be32(inode->rdev);
}

/* ---------------- extended attributes ---------------- */

static struct dts_xattr *dts_xattr_find(struct dts_inode *inode, const char *name,
					u32 nlen)
{
	struct dts_xattr *xa;

	list_for_each_entry(xa, &inode->xattrs, node) {
		if (xa->nlen == nlen && !memcmp(xa->data, name, nlen))
			return xa;
	}
	return NULL;
}

int dts_xattr_set(struct dts_inode *inode, const char *name, u32 nlen,
		  const void *value, u32 vlen, u32 flags)
{
	struct dts_xattr *xa, *old;
	u64 charge;
	int ret;

	if (!nlen || nlen > XATTR_NAME_MAX || vlen > U16_MAX)
		return -E2BIG;
	if ((flags & XATTR_CREATE) && (flags & XATTR_REPLACE))
		return -EINVAL;
	old = dts_xattr_find(inode, name, nlen);
	if (old && (flags & XATTR_CREATE))
		return -EEXIST;
	if (!old && (flags & XATTR_REPLACE))
		return -ENODATA;
	if (old && old->vlen == vlen &&
	    !memcmp(old->data + old->nlen, value, vlen))
		return 0;
	charge = roundup_pow_of_two((u64)nlen + vlen + sizeof(*xa));
	ret = dts_budget_reserve(charge);
	if (ret)
		return ret;
	xa = kmalloc(sizeof(*xa) + nlen + vlen, GFP_KERNEL);
	if (!xa) {
		dts_budget_release(charge);
		return -ENOMEM;
	}
	xa->nlen = nlen;
	xa->vlen = vlen;
	xa->charge = charge;
	memcpy(xa->data, name, nlen);
	memcpy(xa->data + nlen, value, vlen);
	if (old) {
		list_replace(&old->node, &xa->node);
		dts_budget_release(old->charge);
		kfree(old);
	} else {
		list_add_tail(&xa->node, &inode->xattrs);
	}
	inode->generation++;
	dts_export_mark(inode);
	return 0;
}

int dts_xattr_get(struct dts_inode *inode, const char *name, u32 nlen,
		  u8 *out, u32 *out_len)
{
	struct dts_xattr *xa = dts_xattr_find(inode, name, nlen);

	if (!xa)
		return -ENODATA;
	*out_len = xa->vlen;
	if (out)
		memcpy(out, xa->data + xa->nlen, xa->vlen);
	return 0;
}

int dts_xattr_list(struct dts_inode *inode, u8 *out, u32 size, u32 *out_len)
{
	struct dts_xattr *xa;
	u32 used = 0;

	list_for_each_entry(xa, &inode->xattrs, node) {
		if (used + xa->nlen + 1 > size)
			return -E2BIG;
		memcpy(out + used, xa->data, xa->nlen);
		used += xa->nlen;
		out[used++] = 0;
	}
	*out_len = used;
	return 0;
}

int dts_xattr_remove(struct dts_inode *inode, const char *name, u32 nlen)
{
	struct dts_xattr *xa = dts_xattr_find(inode, name, nlen);

	if (!xa)
		return -ENODATA;
	list_del(&xa->node);
	dts_budget_release(xa->charge);
	kfree(xa);
	inode->generation++;
	dts_export_mark(inode);
	return 0;
}

/* PRD digest-xattr (D01-C5, feature 1): the server is the authoritative
 * invalidation point for the client-produced SHA-256 digest xattr.  Bazel
 * trusts the raw 32 bytes without validation, so a stale attribute means a
 * wrong build: every data/content mutation drops this attribute before the
 * mutating frame is acked.  Empty (or over-long) param = feature inert.
 * The removal is binary-irrelevant (name lookup only) and idempotent. */
static char *dts_param_digest_xattr_name = "user.sha256";
module_param_named(digest_xattr_name, dts_param_digest_xattr_name, charp, 0444);
MODULE_PARM_DESC(digest_xattr_name,
		 "content-digest xattr dropped before any data mutation ack (empty = feature inert)");

/* The parameter is 0444 (immutable after load): its length is computed once
 * at module init, so the hot-path helper is a single name table lookup plus
 * (when absent, the common case) an immediate -ENODATA return.  0 = inert. */
static u32 dts_digest_xattr_nlen;

static void dts_digest_xattr_init(void)
{
	const char *name = dts_param_digest_xattr_name;
	u32 nlen;

	if (!name || !name[0])
		return;
	nlen = strlen(name);
	if (nlen > XATTR_NAME_MAX)
		return;
	WRITE_ONCE(dts_digest_xattr_nlen, nlen);
}

void dts_digest_xattr_drop(struct dts_inode *inode)
{
	u32 nlen = READ_ONCE(dts_digest_xattr_nlen);

	if (!inode || !nlen)
		return;
	if (!dts_xattr_remove(inode,
			      READ_ONCE(dts_param_digest_xattr_name), nlen))
		atomic64_inc(&dtfs_srv.stats.digest_xattr_drops);
}

/* D01-C5: the SETXATTR expected-generation precondition is scoped to the
 * configured digest name only -- a versioned store of any other xattr
 * would be a protocol misuse (-EINVAL at the handler) and the inert
 * configuration (empty/invalid name) has nothing to protect. */
bool dts_digest_xattr_same(const void *name, u32 nlen)
{
	u32 dlen = READ_ONCE(dts_digest_xattr_nlen);

	return dlen && nlen == dlen &&
	       !memcmp(name, READ_ONCE(dts_param_digest_xattr_name), dlen);
}

/* ---------------- directories ---------------- */

static int dts_name_cmp(const char *a, u32 alen, const char *b, u32 blen)
{
	u32 n = min(alen, blen);
	int ret = memcmp(a, b, n);

	if (ret)
		return ret;
	if (alen == blen)
		return 0;
	return alen < blen ? -1 : 1;
}

int dts_name_valid(const char *name, u32 len)
{
	if (!len || len > DTS_NAME_MAX)
		return -ENAMETOOLONG;
	if (memchr(name, '/', len) || memchr(name, 0, len))
		return -EINVAL;
	if ((len == 1 && name[0] == '.') ||
	    (len == 2 && name[0] == '.' && name[1] == '.'))
		return -EINVAL;
	return 0;
}

/* B14 window 8: single-directory scaling.  The dirent table was a name-
 * sorted list scanned linearly for every lookup AND every insert (the
 * O(N) EEXIST check plus the O(N) sorted-position scan), i.e. O(N^2) over
 * a create or delete pass -- the real node's 1M-entry create curve
 * (42 s -> 1080 s per 100k) and the 95-minute unlink pass.  A per-
 * directory name hash makes lookup/insert/remove O(1) amortised; the
 * list stays as the enumeration order (insertion order; readdir makes no
 * ordering promise and READDIR_COOKIE walks its own creation-order
 * list). */
#define DTS_DIR_HASH_MIN 256U
#define DTS_DIR_HASH_MAX_BITS 20
static u32 dts_dir_hash_of(struct dts_inode *dir, const char *name, u32 len)
{
	return full_name_hash(NULL, name, len) & dir->u.dir.name_mask;
}
static void dts_dir_hash_rebuild(struct dts_inode *dir, unsigned int buckets)
{
	struct hlist_head *table;
	struct dts_dirent *de;
	unsigned int i;

	table = kvmalloc_array(buckets, sizeof(*table), GFP_KERNEL);
	if (!table)
		return;		/* keep the old index (or none) on failure */
	for (i = 0; i < buckets; i++)
		INIT_HLIST_HEAD(&table[i]);
	kvfree(dir->u.dir.name_hash);
	dir->u.dir.name_hash = table;
	dir->u.dir.name_mask = buckets - 1;
	list_for_each_entry(de, &dir->u.dir.entries, node)
		hlist_add_head(&de->hnode,
			       &table[dts_dir_hash_of(dir, de->name, de->len)]);
}
struct dts_dirent *dts_dirent_find(struct dts_inode *dir, const char *name, u32 len)
{
	struct dts_dirent *de;

	if (!dir || dir->kind != DTS_KIND_DIR)
		return NULL;
	if (dir->u.dir.name_hash) {
		hlist_for_each_entry(de,
				     &dir->u.dir.name_hash[dts_dir_hash_of(dir, name, len)],
				     hnode) {
			if (dts_name_cmp(name, len, de->name, de->len) == 0)
				return de;
		}
		return NULL;
	}
	list_for_each_entry(de, &dir->u.dir.entries, node) {
		if (dts_name_cmp(name, len, de->name, de->len) == 0)
			return de;
	}
	return NULL;
}

/* Rank 9 (A10): @charged skips the (sleeping) budget admission because the
 * caller already reserved the exact charge outside ns_lock. */
static struct dts_dirent *dts_dirent_alloc_ex(const char *name, u32 len,
					      u64 ino, bool charged)
{
	struct dts_dirent *de;

	if (!charged && dts_budget_reserve(sizeof(*de) + len + 1))
		return ERR_PTR(-EBUSY);
	de = kzalloc(sizeof(*de) + len + 1, GFP_KERNEL);
	if (!de) {
		if (!charged)
			dts_budget_release(sizeof(*de) + len + 1);
		return ERR_PTR(-ENOMEM);
	}
	de->len = len;
	de->ino = ino;
	de->cookie = (u64)atomic64_inc_return(&dtfs_srv.dirent_seq);
	INIT_LIST_HEAD(&de->ck_node);
	INIT_HLIST_NODE(&de->hnode);
	memcpy(de->name, name, len);
	de->name[len] = 0;
	return de;
}

static struct dts_dirent *dts_dirent_alloc(const char *name, u32 len, u64 ino)
{
	return dts_dirent_alloc_ex(name, len, ino, false);
}

void dts_dirent_free(struct dts_dirent *de)
{
	dts_budget_release(sizeof(*de) + de->len + 1);
	kfree(de);
}

static void dts_dirent_insert(struct dts_inode *dir, struct dts_dirent *de)
{
	list_add_tail(&de->node, &dir->u.dir.entries);
	list_add_tail(&de->ck_node, &dir->u.dir.ck_entries);
	dir->u.dir.nentries++;
	if (dir->u.dir.name_hash) {
		unsigned int buckets = dir->u.dir.name_mask + 1;
		bool rebuilt = false;

		if (dir->u.dir.nentries > buckets * 2 &&
		    buckets < (1U << DTS_DIR_HASH_MAX_BITS)) {
			dts_dir_hash_rebuild(dir, buckets * 2);
			rebuilt = dir->u.dir.name_mask + 1 == buckets * 2;
		}
		if (!rebuilt)
			hlist_add_head(&de->hnode,
				       &dir->u.dir.name_hash[dts_dir_hash_of(dir,
						de->name, de->len)]);
	} else if (dir->u.dir.nentries >= DTS_DIR_HASH_MIN) {
		dts_dir_hash_rebuild(dir, DTS_DIR_HASH_MIN);
	}
}

static void dts_dirent_remove(struct dts_inode *dir, struct dts_dirent *de)
{
	if (dir->u.dir.name_hash)
		hlist_del_init(&de->hnode);
	list_del(&de->node);
	list_del(&de->ck_node);
	dir->u.dir.nentries--;
	dts_dirent_free(de);
}

static void dts_dir_touch(struct dts_inode *dir)
{
	struct timespec64 now;

	ktime_get_real_ts64(&now);
	mutex_lock(&dir->lock);
	dir->ctime_ns = timespec64_to_ns(&now);
	dir->mtime_ns = dir->ctime_ns;
	dir->generation++;
	mutex_unlock(&dir->lock);
	dts_export_mark(dir);
}

/* ---------------- inode creation / removal ---------------- */

/* Rank 9 (A10): @charged skips the (sleeping) budget admission because the
 * caller already reserved the exact charge outside ns_lock. */
static struct dts_inode *dts_inode_alloc_ex(u32 kind, u32 mode, u32 uid,
					    u32 gid, bool charged)
{
	struct dts_inode *inode;
	struct timespec64 now;

	if (!charged && dts_budget_reserve(sizeof(*inode)))
		return ERR_PTR(-EBUSY);
	inode = kzalloc(sizeof(*inode), GFP_KERNEL);
	if (!inode) {
		if (!charged)
			dts_budget_release(sizeof(*inode));
		return ERR_PTR(-ENOMEM);
	}
	refcount_set(&inode->refs, 1);
	mutex_init(&inode->lock);
	INIT_LIST_HEAD(&inode->xattrs);
	inode->kind = kind;
	inode->mode = mode & 07777;
	inode->uid = uid;
	inode->gid = gid;
	inode->generation = 1;
	ktime_get_real_ts64(&now);
	inode->atime_ns = timespec64_to_ns(&now);
	inode->mtime_ns = inode->atime_ns;
	inode->ctime_ns = inode->atime_ns;

	switch (kind) {
	case DTS_KIND_DIR:
		INIT_LIST_HEAD(&inode->u.dir.entries);
		INIT_LIST_HEAD(&inode->u.dir.ck_entries);
		break;
	case DTS_KIND_REG: {
		/* H16: dts_tree_create() 的容量型拒绝是 -EBUSY（可重试），只有
		 * 真实内存失败才是 -ENOMEM；此前统一回 -ENOMEM 让客户端把“预算
		 * 打满”当致命错误，CREATE/MKNOD/TMPFILE 全部失败。原样透传。 */
		int tret = dts_tree_create(inode);

		if (tret) {
			if (!charged)
				dts_budget_release(sizeof(*inode));
			kfree(inode);
			return ERR_PTR(tret);
		}
		break;
	}
		break;
	case DTS_KIND_FIFO:
	case DTS_KIND_SOCK:
		xa_init(&inode->u.file.pages);
		break;
	default:
		break;
	}
	return inode;
}

static struct dts_inode *dts_inode_alloc(u32 kind, u32 mode, u32 uid, u32 gid)
{
	return dts_inode_alloc_ex(kind, mode, uid, gid, false);
}

static void dts_inode_free_all(struct dts_inode *inode)
{
	dts_inode_free_data(inode);
	dts_budget_release(sizeof(*inode));
	kfree(inode);
}

/* ns_lock held for writing.  On success returns the new inode carrying one
 * extra reference for the caller (table reference included in refs). */
/* @credit != NULL means the caller pre-paid the dirent and inode budget
 * charges outside ns_lock (Rank 9): the allocations skip their own admission
 * and every failure path releases exactly the credits it did not consume. */
static struct dts_inode *dts_create_inode_impl(struct dts_inode *dir,
					       const char *name, u32 len,
					       u32 kind, u32 mode, u32 uid,
					       u32 gid, u32 rdev,
					       const char *target, u32 target_len,
					       u64 ino,
					       const struct dts_create_credit *credit)
{
	bool charged = credit != NULL;
	struct dts_dirent *de;
	struct dts_inode *inode;
	int ret;

	if (dir->kind != DTS_KIND_DIR) {
		ret = -ENOTDIR;
		goto out_credit;
	}
	if (dir->snap_owned) {
		ret = -EROFS;	/* snapshots are frozen */
		goto out_credit;
	}
	ret = dts_name_valid(name, len);
	if (ret)
		goto out_credit;
	if (dts_dirent_find(dir, name, len)) {
		ret = -EEXIST;
		goto out_credit;
	}
	if (ino ? xa_load(&dtfs_srv.inodes, ino) != NULL
		: dtfs_srv.next_ino > dts_ino_limit) {
		ret = ino ? -EEXIST : -ENOSPC;
		goto out_credit;
	}

	de = dts_dirent_alloc_ex(name, len, 0, charged);
	if (IS_ERR(de)) {
		ret = PTR_ERR(de);
		goto out_credit;
	}

	inode = dts_inode_alloc_ex(kind, mode, uid, gid, charged);
	if (IS_ERR(inode)) {
		if (charged)
			dts_budget_release(credit->inode);
		dts_dirent_free(de);
		return inode;
	}
	if (kind == DTS_KIND_SYMLINK) {
		if (!target || target_len >= 4096) {
			dts_inode_free_all(inode);
			dts_dirent_free(de);
			return ERR_PTR(-ENAMETOOLONG);
		}
		if (dts_budget_reserve(target_len + 1)) {
			dts_inode_free_all(inode);
			dts_dirent_free(de);
			return ERR_PTR(-EBUSY);
		}
		inode->u.symlink.target = kmalloc(target_len + 1, GFP_KERNEL);
		if (!inode->u.symlink.target) {
			dts_budget_release(target_len + 1);
			dts_inode_free_all(inode);
			dts_dirent_free(de);
			return ERR_PTR(-ENOMEM);
		}
		memcpy(inode->u.symlink.target, target, target_len);
		inode->u.symlink.target[target_len] = 0;
		inode->u.symlink.len = target_len;
		inode->size = target_len;
	}
	inode->rdev = rdev;
	inode->parent = dir->ino;
	inode->nlink = kind == DTS_KIND_DIR ? 0 : 1;

	if (!ino)
		ino = dtfs_srv.next_ino++;
	inode->ino = ino;
	if (xa_err(xa_store(&dtfs_srv.inodes, ino, inode, GFP_KERNEL))) {
		inode->ino = 0;
		dts_inode_free_all(inode);
		dts_dirent_free(de);
		return ERR_PTR(-ENOMEM);
	}
	de->ino = ino;
	dts_dirent_insert(dir, de);
	dts_export_mark(inode);
	/* A fresh directory's own link count starts at 2 ('.' and '..'), and
	 * its parent gains the subdirectory link. */
	if (kind == DTS_KIND_DIR) {
		inode->nlink = 2;
		dir->nlink++;
	}
	refcount_inc(&inode->refs);
	atomic64_inc(&dtfs_srv.stats.inodes_live);
	dts_dir_touch(dir);
	return inode;

out_credit:
	/* Nothing was allocated: return the whole pre-paid credit. */
	if (charged) {
		dts_budget_release(credit->dirent);
		dts_budget_release(credit->inode);
	}
	return ERR_PTR(ret);
}

struct dts_inode *dts_create_inode_at(struct dts_inode *dir, const char *name, u32 len,
				      u32 kind, u32 mode, u32 uid, u32 gid,
				      u32 rdev, const char *target, u32 target_len,
				      u64 ino)
{
	return dts_create_inode_impl(dir, name, len, kind, mode, uid, gid,
				     rdev, target, target_len, ino, NULL);
}

struct dts_inode *dts_create_inode_credited(struct dts_inode *dir,
					    const char *name, u32 len,
					    u32 kind, u32 mode, u32 uid,
					    u32 gid, u32 rdev,
					    const char *target, u32 target_len,
					    const struct dts_create_credit *credit)
{
	return dts_create_inode_impl(dir, name, len, kind, mode, uid, gid,
				     rdev, target, target_len, 0, credit);
}

void dts_ino_lease_alloc(u64 *base, u32 *count)
{
	*base = atomic64_fetch_add(DTFS_INO_LEASE_COUNT, &dtfs_srv.lease_cursor);
	*count = DTFS_INO_LEASE_COUNT;
}

struct dts_inode *dts_create_inode(struct dts_inode *dir, const char *name, u32 len,
				   u32 kind, u32 mode, u32 uid, u32 gid,
				   u32 rdev, const char *target, u32 target_len)
{
	return dts_create_inode_at(dir, name, len, kind, mode, uid, gid,
				   rdev, target, target_len, 0);
}

/* An inode with no name (O_TMPFILE): nlink stays 0 and only a pin handle
 * keeps it alive, so it is reaped as soon as that handle is closed without
 * ever having been linked into the namespace. */
struct dts_inode *dts_create_unnamed(struct dts_inode *dir, u32 kind, u32 mode,
				     u32 uid, u32 gid)
{
	struct dts_inode *inode;
	u64 ino;

	if (dir->kind != DTS_KIND_DIR)
		return ERR_PTR(-ENOTDIR);
	if (dir->snap_owned)
		return ERR_PTR(-EROFS);	/* snapshots are frozen */
	if (dtfs_srv.next_ino > dts_ino_limit)
		return ERR_PTR(-ENOSPC);
	inode = dts_inode_alloc(kind, mode, uid, gid);
	if (IS_ERR(inode))
		return inode;
	inode->parent = dir->ino;
	inode->nlink = 0;
	ino = dtfs_srv.next_ino++;
	inode->ino = ino;
	{
		void *old = xa_store(&dtfs_srv.inodes, ino, inode, GFP_KERNEL);

		if (IS_ERR(old)) {
			inode->ino = 0;
			dts_inode_free_all(inode);
			return ERR_CAST(old);
		}
	}
	refcount_inc(&inode->refs);
	atomic64_inc(&dtfs_srv.stats.inodes_live);
	return inode;
}

/* ---------------- volatile snapshot copies (opcode 45) ----------------
 *
 * A snapshot capture is a deep copy of the namespace subtree: every inode
 * gets a fresh copy (attributes, timestamps, xattrs, symlink target, dirent
 * structure), regular-file bytes are shared O(1) through dts_tree_clone()
 * (COW on either side afterwards), and hard links are rebuilt from a
 * src->dst inode map so the copy's sharing matches the source.  Copies are
 * marked snap_owned (read-only, EROFS on mutation); the caller keeps a
 * reference on the detached root so the registry pins the whole subtree.
 *
 * All copy/teardown below runs under ns_lock for writing and may sleep
 * (budget admission, allocations).  Every failure path leaves no partial
 * tree: either nothing was created, or the caller tears the partial tree
 * down with dts_snap_destroy_tree().
 */

/* Create one copy of `src` (metadata + body, no children). */
static struct dts_inode *dts_snap_inode_new(struct dts_inode *src,
					    struct dts_inode *parent,
					    bool mark_ro)
{
	struct dts_inode *dst;
	struct dts_xattr *xa;
	int ret;

	dst = dts_inode_alloc(src->kind, src->mode, src->uid, src->gid);
	if (IS_ERR(dst))
		return dst;
	dst->parent = parent ? parent->ino : 0;
	dst->rdev = src->rdev;
	dst->atime_ns = src->atime_ns;
	dst->mtime_ns = src->mtime_ns;
	dst->ctime_ns = src->ctime_ns;
	dst->size = src->size;
	/* A pending-truncate watermark (H2) is part of the captured state: the
	 * shared tree may still hold extents above it, and a later whole-file
	 * clone of this copy must keep the same release obligation. */
	dst->trunc_watermark = src->trunc_watermark;
	dst->snap_owned = mark_ro;

	mutex_lock(&src->lock);
	if (src->kind == DTS_KIND_SYMLINK && src->u.symlink.target) {
		u32 tlen = src->u.symlink.len;

		if (dts_budget_reserve(tlen + 1)) {
			ret = -EBUSY;
			goto out_fail;
		}
		dst->u.symlink.target = kmalloc(tlen + 1, GFP_KERNEL);
		if (!dst->u.symlink.target) {
			dts_budget_release(tlen + 1);
			ret = -ENOMEM;
			goto out_fail;
		}
		memcpy(dst->u.symlink.target, src->u.symlink.target, tlen + 1);
		dst->u.symlink.len = tlen;
	} else if (src->kind == DTS_KIND_REG) {
		/* Shares the COW extent root and copies the logical size; the
		 * source inode lock makes this a consistent capture point.
		 * A10-C1 barrier: buffered partial-granule writes are COW'd into
		 * the tree first so the copy captures the current content. */
		ret = dts_tree_flush_wbufs(src);
		if (ret)
			goto out_fail;
		ret = dts_tree_clone(src, dst);
		if (ret)
			goto out_fail;
	}
	mutex_lock(&dst->lock);
	list_for_each_entry(xa, &src->xattrs, node) {
		ret = dts_xattr_set(dst, xa->data, xa->nlen,
				    xa->data + xa->nlen, xa->vlen, 0);
		if (ret) {
			mutex_unlock(&dst->lock);
			mutex_unlock(&src->lock);
			dts_inode_free_all(dst);
			return ERR_PTR(ret);
		}
	}
	mutex_unlock(&dst->lock);
	mutex_unlock(&src->lock);

	if (dtfs_srv.next_ino > dts_ino_limit) {
		dts_inode_free_all(dst);
		return ERR_PTR(-ENOSPC);
	}
	dst->ino = dtfs_srv.next_ino++;
	if (xa_err(xa_store(&dtfs_srv.inodes, dst->ino, dst, GFP_KERNEL))) {
		dst->ino = 0;
		dts_inode_free_all(dst);
		return ERR_PTR(-ENOMEM);
	}
	/* One reference for the new inode table slot, one for the caller. */
	refcount_inc(&dst->refs);
	atomic64_inc(&dtfs_srv.stats.inodes_live);
	/* The xattr copy above ran while this inode had no number yet (the
	 * exporter ignores unnumbered inodes); queue the copy now so its
	 * absolute NODE/DIRENT/EXTENT records enter the export stream. */
	dts_export_mark(dst);
	return dst;

out_fail:
	mutex_unlock(&src->lock);
	dts_inode_free_all(dst);
	return ERR_PTR(ret);
}

/* Insert a copied child under `dir`, mirroring dts_create_inode_at's link
 * accounting: directories start at nlink 2 and gain a parent link; other
 * kinds gain one link per name (so hard-linked copies reconstruct nlink). */
static int dts_snap_link_child(struct dts_inode *dir, const char *name,
			       u32 len, struct dts_inode *child)
{
	struct dts_dirent *de;

	de = dts_dirent_alloc(name, len, child->ino);
	if (IS_ERR(de))
		return PTR_ERR(de);
	dts_dirent_insert(dir, de);
	if (child->kind == DTS_KIND_DIR) {
		child->nlink = 2;
		dir->nlink++;
	} else {
		child->nlink++;
	}
	/* The link changes both sides: queue the parent (new DIRENT_ADD and
	 * nlink) and the child (nlink) for the incremental export stream. */
	dts_export_mark(dir);
	dts_export_mark(child);
	return 0;
}

struct dts_snap_work {
	struct list_head node;
	struct dts_inode *src;
	struct dts_inode *dst;
};

/* Copy every entry of src_dir into dst_dir; subdirectories are queued as
 * (src,dst) pairs for the caller's work list.  *created counts new inodes.
 * The queue takes ownership of the source inode reference held for it. */
static int dts_snap_copy_entries(struct dts_inode *src_dir,
				 struct dts_inode *dst_dir,
				 struct xarray *map, struct list_head *work,
				 bool mark_ro, u64 *created)
{
	struct dts_dirent *de;

	list_for_each_entry(de, &src_dir->u.dir.entries, node) {
		struct dts_inode *mapped, *nsrc, *ndst;
		struct dts_snap_work *w;
		int ret;

		mapped = xa_load(map, de->ino);
		if (mapped) {
			if (mapped->kind == DTS_KIND_DIR)
				return -EIO;	/* directories cannot be hard-linked */
			ret = dts_snap_link_child(dst_dir, de->name, de->len,
						  mapped);
			if (ret)
				return ret;
			continue;
		}
		nsrc = dts_inode_get_locked(de->ino);
		if (!nsrc)
			return -ENOENT;	/* dirent without inode: table corruption */
		ndst = dts_snap_inode_new(nsrc, dst_dir, mark_ro);
		if (IS_ERR(ndst)) {
			dts_inode_put(nsrc);
			return PTR_ERR(ndst);
		}
		if (xa_err(xa_store(map, de->ino, ndst, GFP_KERNEL))) {
			/* Still detached (not linked yet): free it directly. */
			dts_inode_put(ndst);
			dts_inode_free_if_unlinked(ndst);
			dts_inode_put(nsrc);
			return -ENOMEM;
		}
		ret = dts_snap_link_child(dst_dir, de->name, de->len, ndst);
		if (ret) {
			dts_inode_put(ndst);
			dts_inode_free_if_unlinked(ndst);
			dts_inode_put(nsrc);
			return ret;
		}
		/* The child is linked into the copied tree: drop the caller
		 * reference dts_snap_inode_new returned.  Only the table reference
		 * may remain, or teardown's free_if_unlinked() (refs==1) would
		 * strand every non-root copy (nlink=0, refs=2) and leak inodes,
		 * budget and chunk references on every delete.  The pointer stays
		 * valid for the queue/map: the linked inode keeps its table
		 * reference for the whole capture/teardown under ns_lock. */
		dts_inode_put(ndst);
		(*created)++;
		if (ndst->kind == DTS_KIND_DIR) {
			w = kmalloc(sizeof(*w), GFP_KERNEL);
			if (!w) {
				dts_inode_put(nsrc);
				return -ENOMEM;	/* partial tree: caller destroys it */
			}
			w->src = nsrc;	/* reference moves into the work item */
			w->dst = ndst;
			list_add_tail(&w->node, work);
		} else {
			dts_inode_put(nsrc);
		}
	}
	return 0;
}

static void dts_snap_work_drain(struct list_head *work)
{
	while (!list_empty(work)) {
		struct dts_snap_work *w = list_first_entry(work,
							   struct dts_snap_work,
							   node);

		list_del(&w->node);
		dts_inode_put(w->src);
		kfree(w);
	}
}

/* Recursively unlink and free one copied directory's entries.  Removed
 * subdirectory dirents double as DFS stack nodes (no allocation and no
 * recursion, so nesting depth is bounded only by memory). */
static void dts_snap_drain_dir(struct dts_inode *dir, struct list_head *stack)
{
	struct dts_dirent *de;

	while ((de = list_first_entry_or_null(&dir->u.dir.entries,
					      struct dts_dirent, node))) {
		struct dts_inode *child;

		child = xa_load(&dtfs_srv.inodes, de->ino);
		if (dir->u.dir.name_hash)
			hlist_del_init(&de->hnode);
		list_del(&de->node);
		list_del(&de->ck_node);
		dir->u.dir.nentries--;
		if (!child) {
			dts_dirent_free(de);
			continue;
		}
		if (child->kind == DTS_KIND_DIR) {
			if (dir->nlink)
				dir->nlink--;
			child->nlink = 0;
			de->ino = (u64)(unsigned long)child;
			list_add_tail(&de->node, stack);
			continue;
		}
		dts_dirent_free(de);
		if (child->nlink)
			child->nlink--;
		if (!child->nlink)
			dts_inode_free_if_unlinked(child);
	}
}

void dts_snap_destroy_tree(struct dts_inode *root)
{
	LIST_HEAD(stack);

	if (!root)
		return;
	root->nlink = 0;
	/* Only a directory root owns an entries list.  A file/symlink/FIFO root
	 * aliases the union with its own payload (u.symlink.target, page
	 * xarray); draining it as a list would walk arbitrary pointers and
	 * corrupt or double-free them under ns_lock. */
	if (root->kind == DTS_KIND_DIR)
		dts_snap_drain_dir(root, &stack);
	while (!list_empty(&stack)) {
		struct dts_dirent *de = list_first_entry(&stack,
							 struct dts_dirent, node);
		struct dts_inode *dir;

		list_del(&de->node);
		dir = (struct dts_inode *)(unsigned long)de->ino;
		dts_dirent_free(de);
		dts_snap_drain_dir(dir, &stack);
		dts_inode_free_if_unlinked(dir);
	}
	/* Consume the caller's reference on the root: with no other holder the
	 * inode is freed immediately, otherwise its final put reaps it. */
	dts_inode_put(root);
	dts_inode_free_if_unlinked(root);
}

static void dts_snap_unlink_named(struct dts_inode *dst_dir, const char *name,
				  u32 len, struct dts_inode *root)
{
	struct dts_dirent *de = dts_dirent_find(dst_dir, name, len);

	if (de && de->ino == root->ino) {
		dts_dirent_remove(dst_dir, de);
		if (root->kind == DTS_KIND_DIR)
			dst_dir->nlink--;
	}
}

/* Deep-copy `src` either as a detached tree (dst_parent == NULL) or as a new
 * named entry under dst_parent.  On failure nothing survives. */
static struct dts_inode *dts_snap_build(struct dts_inode *src,
					struct dts_inode *dst_parent,
					const char *name, u32 len,
					u64 *n_inodes)
{
	struct xarray map;
	LIST_HEAD(work);
	struct dts_inode *root;
	bool mark_ro = dst_parent == NULL;
	u64 created = 1;
	int ret;

	xa_init(&map);
	root = dts_snap_inode_new(src, dst_parent, mark_ro);
	if (IS_ERR(root))
		return root;
	if (xa_err(xa_store(&map, src->ino, root, GFP_KERNEL))) {
		ret = -ENOMEM;
		goto fail;
	}
	if (dst_parent) {
		ret = dts_snap_link_child(dst_parent, name, len, root);
		if (ret)
			goto fail;
	}
	if (root->kind == DTS_KIND_DIR) {
		struct dts_snap_work *w = kmalloc(sizeof(*w), GFP_KERNEL);

		if (!w) {
			ret = -ENOMEM;
			goto fail;
		}
		w->src = dts_inode_get_locked(src->ino);
		if (!w->src) {
			kfree(w);
			ret = -ENOENT;
			goto fail;
		}
		w->dst = root;
		list_add_tail(&w->node, &work);
	}
	while (!list_empty(&work)) {
		struct dts_snap_work *w = list_first_entry(&work,
							   struct dts_snap_work,
							   node);

		list_del(&w->node);
		ret = dts_snap_copy_entries(w->src, w->dst, &map, &work,
					    mark_ro, &created);
		dts_inode_put(w->src);
		kfree(w);
		if (ret)
			goto fail;
	}
	xa_destroy(&map);
	*n_inodes = created;
	return root;

fail:
	dts_snap_work_drain(&work);
	if (dst_parent)
		dts_snap_unlink_named(dst_parent, name, len, root);
	dts_snap_destroy_tree(root);
	xa_destroy(&map);
	return ERR_PTR(ret);
}

struct dts_inode *dts_snap_copy_detached(struct dts_inode *src, u64 *n_inodes)
{
	if (!src)
		return ERR_PTR(-EINVAL);
	return dts_snap_build(src, NULL, NULL, 0, n_inodes);
}

struct dts_inode *dts_snap_clone_into(struct dts_inode *src,
				      struct dts_inode *dst_dir,
				      const char *name, u32 len, u64 *n_inodes)
{
	int ret;

	if (!src || !dst_dir)
		return ERR_PTR(-EINVAL);
	if (dst_dir->kind != DTS_KIND_DIR)
		return ERR_PTR(-ENOTDIR);
	if (dst_dir->snap_owned)
		return ERR_PTR(-EROFS);
	ret = dts_name_valid(name, len);
	if (ret)
		return ERR_PTR(ret);
	if (dts_dirent_find(dst_dir, name, len))
		return ERR_PTR(-EEXIST);
	return dts_snap_build(src, dst_dir, name, len, n_inodes);
}

int dts_unlink_inode(struct dts_inode *dir, const char *name, u32 len, bool rmdir)
{
	struct dts_dirent *de;
	struct dts_inode *inode;

	if (dir->kind != DTS_KIND_DIR)
		return -ENOTDIR;
	if (dir->snap_owned)
		return -EROFS;	/* snapshots are frozen */
	de = dts_dirent_find(dir, name, len);
	if (!de)
		return -ENOENT;
	inode = xa_load(&dtfs_srv.inodes, de->ino);
	if (!inode)
		return -ENOENT;
	if (rmdir) {
		if (inode->kind != DTS_KIND_DIR)
			return -ENOTDIR;
		if (inode->u.dir.nentries)
			return -ENOTEMPTY;
		inode->nlink = 0;
		dir->nlink--;
	} else {
		if (inode->kind == DTS_KIND_DIR)
			return -EISDIR;
		if (!inode->nlink)
			return -ENOENT;
		inode->nlink--;
	}
	dts_dirent_remove(dir, de);
	dts_dir_touch(dir);
	/* PRD digest-xattr (D01-C5): a removed name must not keep a trusted
	 * digest on an inode that survives on another link (or is about to be
	 * reaped); fail-closed like every other mutation, and per META_BATCH
	 * UNLINK item this runs before the item result is reported. */
	mutex_lock(&inode->lock);
	dts_digest_xattr_drop(inode);
	mutex_unlock(&inode->lock);
	if (inode->nlink > 0)
		dts_export_mark(inode);
	dts_reap_locked(inode);
	return 0;
}

/* True when `root` is `candidate` itself or one of its ancestors. */
static bool dts_is_descendant(struct dts_inode *root, struct dts_inode *candidate)
{
	struct dts_inode *cur = candidate;
	unsigned int depth = 0;

	while (cur && depth++ < DTS_MAX_INODES) {
		if (cur == root)
			return true;
		if (!cur->parent || cur->parent == cur->ino)
			return false;
		cur = xa_load(&dtfs_srv.inodes, cur->parent);
	}
	return false;
}

int dts_rename_inode(struct dts_inode *old_dir, const char *old_name, u32 old_len,
		     struct dts_inode *new_dir, const char *new_name, u32 new_len,
		     unsigned int flags)
{
	struct dts_dirent *ode, *nde, *newde;
	struct dts_inode *src, *tgt = NULL;
	int ret;

	if (flags & ~(RENAME_NOREPLACE | RENAME_EXCHANGE | RENAME_WHITEOUT))
		return -EOPNOTSUPP;
	if ((flags & RENAME_WHITEOUT) && (flags & RENAME_EXCHANGE))
		return -EINVAL;
	if (old_dir->kind != DTS_KIND_DIR || new_dir->kind != DTS_KIND_DIR)
		return -ENOTDIR;
	if (old_dir->snap_owned || new_dir->snap_owned)
		return -EROFS;	/* snapshots are frozen */
	ret = dts_name_valid(new_name, new_len);
	if (ret)
		return ret;
	ode = dts_dirent_find(old_dir, old_name, old_len);
	if (!ode)
		return -ENOENT;
	src = xa_load(&dtfs_srv.inodes, ode->ino);
	if (!src)
		return -ENOENT;
	nde = dts_dirent_find(new_dir, new_name, new_len);
	if (nde == ode)
		return 0;

	if (flags & RENAME_EXCHANGE) {
		if (!nde)
			return -ENOENT;
		tgt = xa_load(&dtfs_srv.inodes, nde->ino);
		if (!tgt)
			return -ENOENT;
		if (src->kind == DTS_KIND_DIR && dts_is_descendant(src, new_dir))
			return -EINVAL;
		if (tgt->kind == DTS_KIND_DIR && dts_is_descendant(tgt, old_dir))
			return -EINVAL;
		/* Swapping the two entries keeps both parent link counts; only
		 * which ino each name refers to changes. */
		ode->ino = tgt->ino;
		nde->ino = src->ino;
		src->parent = new_dir->ino;
		tgt->parent = old_dir->ino;
		if (src->kind == DTS_KIND_DIR) {
			old_dir->nlink--;
			new_dir->nlink++;
		}
		if (tgt->kind == DTS_KIND_DIR) {
			new_dir->nlink--;
			old_dir->nlink++;
		}
		dts_export_mark(src);
		dts_export_mark(tgt);
		dts_dir_touch(old_dir);
		dts_dir_touch(new_dir);
		return 0;
	}

	if (nde) {
		if (flags & RENAME_NOREPLACE)
			return -EEXIST;
		tgt = xa_load(&dtfs_srv.inodes, nde->ino);
		if (!tgt)
			return -ENOENT;
		/* POSIX: renaming one link of a file onto another link of the
		 * same file is a documented no-op, not a replacement. */
		if (tgt == src)
			return 0;
		if (src->kind == DTS_KIND_DIR) {
			if (tgt->kind != DTS_KIND_DIR)
				return -ENOTDIR;
			if (tgt->u.dir.nentries)
				return -ENOTEMPTY;
		} else if (tgt->kind == DTS_KIND_DIR) {
			return -EISDIR;
		}
	}
	if (src->kind == DTS_KIND_DIR && dts_is_descendant(src, new_dir))
		return -EINVAL;

	newde = dts_dirent_alloc(new_name, new_len, src->ino);
	if (IS_ERR(newde))
		return PTR_ERR(newde);

	if (tgt) {
		dts_dirent_remove(new_dir, nde);
		if (tgt->kind == DTS_KIND_DIR) {
			tgt->nlink = 0;
			new_dir->nlink--;
		} else if (tgt->nlink) {
			tgt->nlink--;
		}
		/* PRD digest-xattr: a rename that replaces an existing target
		 * must not let a path-level stale digest survive (D01-C5's
		 * rename-over counterexample); the replaced inode is reaped
		 * right below, so this is a no-op in the common case and the
		 * fail-closed answer when the target survives on another link. */
		mutex_lock(&tgt->lock);
		dts_digest_xattr_drop(tgt);
		mutex_unlock(&tgt->lock);
		if (tgt->nlink > 0)
			dts_export_mark(tgt);
		dts_reap_locked(tgt);
	}
	if (old_dir->u.dir.name_hash)
		hlist_del_init(&ode->hnode);
	list_del(&ode->node);
	list_del(&ode->ck_node);
	old_dir->u.dir.nentries--;
	dts_dirent_free(ode);
	dts_dirent_insert(new_dir, newde);
	src->parent = new_dir->ino;
	dts_export_mark(src);
	if (src->kind == DTS_KIND_DIR) {
		old_dir->nlink--;
		new_dir->nlink++;
	}
	if (flags & RENAME_WHITEOUT) {
		struct dts_inode *wh;
		struct dts_dirent *wde;

		/* overlayfs 白化：源名位置留下 char 0,0 白化项。 */
		wh = dts_create_unnamed(old_dir, DTS_KIND_CHR, 0600, 0, 0);
		if (IS_ERR(wh)) {
			dts_dir_touch(old_dir);
			dts_dir_touch(new_dir);
			return PTR_ERR(wh);
		}
		wde = dts_dirent_alloc(old_name, old_len, wh->ino);
		if (IS_ERR(wde)) {
			int err = PTR_ERR(wde);

			dts_inode_put_locked(wh);
			dts_dir_touch(old_dir);
			dts_dir_touch(new_dir);
			return err;
		}
		dts_dirent_insert(old_dir, wde);
		wh->nlink = 1;
		dts_export_mark(wh);
		dts_inode_put_locked(wh);
	}
	dts_dir_touch(old_dir);
	dts_dir_touch(new_dir);
	return 0;
}

int dts_link_inode(struct dts_inode *inode, struct dts_inode *dir,
		   const char *name, u32 len)
{
	struct dts_dirent *de;
	int ret;

	if (inode->kind == DTS_KIND_DIR)
		return -EPERM;
	if (dir->kind != DTS_KIND_DIR)
		return -ENOTDIR;
	if (inode->snap_owned || dir->snap_owned)
		return -EROFS;	/* snapshots are frozen */
	ret = dts_name_valid(name, len);
	if (ret)
		return ret;
	if (dts_dirent_find(dir, name, len))
		return -EEXIST;
	de = dts_dirent_alloc(name, len, inode->ino);
	if (IS_ERR(de))
		return PTR_ERR(de);
	dts_dirent_insert(dir, de);
	inode->nlink++;
	dts_export_mark(inode);
	dts_dir_touch(dir);
	return 0;
}

/* ---------------- handles ---------------- */

static int dts_acc_subset(u32 old_flags, u32 new_flags)
{
	u32 old_acc = old_flags & O_ACCMODE;
	u32 new_acc = new_flags & O_ACCMODE;

	switch (new_acc) {
	case O_RDONLY:
		return 0;
	case O_WRONLY:
		return old_acc == O_WRONLY || old_acc == O_RDWR ? 0 : -EACCES;
	case O_RDWR:
		return old_acc == O_RDWR ? 0 : -EACCES;
	default:
		return -EINVAL;
	}
}

struct dts_handle *dts_handle_open(struct dts_inode *inode, u64 mount_id, u32 uid,
				   u32 flags, u64 dup_fh, bool pin)
{
	struct dts_handle *handle;
	int ret;

	if (inode->snap_owned && (flags & O_ACCMODE) != O_RDONLY)
		return ERR_PTR(-EROFS);	/* snapshots are frozen */
	if (dup_fh) {
		struct dts_handle *old;

		mutex_lock(&dtfs_srv.handle_lock);
		old = xa_load(&dtfs_srv.handles, dup_fh);
		if (!old || old->ino != inode->ino || old->mount_id != mount_id) {
			mutex_unlock(&dtfs_srv.handle_lock);
			return ERR_PTR(-EBADF);
		}
		ret = dts_acc_subset(old->open_flags, flags);
		if (ret) {
			mutex_unlock(&dtfs_srv.handle_lock);
			return ERR_PTR(ret);
		}
		refcount_inc(&inode->refs);
		mutex_unlock(&dtfs_srv.handle_lock);
	} else {
		refcount_inc(&inode->refs);
	}

	if (dts_budget_reserve(sizeof(*handle))) {
		dts_inode_put(inode);
		return ERR_PTR(-EBUSY);
	}
	handle = kzalloc(sizeof(*handle), GFP_KERNEL);
	if (!handle) {
		dts_budget_release(sizeof(*handle));
		dts_inode_put(inode);
		return ERR_PTR(-ENOMEM);
	}
	handle->ino = inode->ino;
	handle->mount_id = mount_id;
	handle->uid = uid;
	handle->open_flags = flags;
	handle->pin = pin;
	handle->inode = inode;

	mutex_lock(&dtfs_srv.handle_lock);
	handle->fh = dtfs_srv.next_fh++;
	if (!dtfs_srv.next_fh)
		dtfs_srv.next_fh = 1;
	ret = xa_err(xa_store(&dtfs_srv.handles, handle->fh, handle, GFP_KERNEL));
	mutex_unlock(&dtfs_srv.handle_lock);
	if (ret) {
		dts_budget_release(sizeof(*handle));
		kfree(handle);
		dts_inode_put(inode);
		return ERR_PTR(-ENOMEM);
	}
	atomic64_inc(&dtfs_srv.stats.handles_live);
	return handle;
}

/* ns_lock held for writing: erase the handle, drop its inode reference and
 * reap the inode if this was the last reference. */
int dts_handle_close(u64 fh, u64 mount_id)
{
	struct dts_handle *handle;
	struct dts_inode *inode;
	int ret = 0;

	mutex_lock(&dtfs_srv.handle_lock);
	handle = xa_load(&dtfs_srv.handles, fh);
	if (!handle || handle->mount_id != mount_id) {
		mutex_unlock(&dtfs_srv.handle_lock);
		return -EBADF;
	}
	xa_erase(&dtfs_srv.handles, fh);
	mutex_unlock(&dtfs_srv.handle_lock);
	inode = handle->inode;
	kfree(handle);
	atomic64_dec(&dtfs_srv.stats.handles_live);
	dts_budget_release(sizeof(*handle));
	dts_inode_put_locked(inode);
	return ret;
}

/* H15a 收尾：按 fh 解析句柄指向的 inode 号（仅用于 claim 门禁的 ino==0
 * 场景——WRITE/SETATTR/FALLOC/WRITE_BATCH 项可以只带 fh）。句柄持有 inode
 * 引用，读 ino 在 handle_lock 下安全。 */
u64 dts_handle_ino(u64 fh)
{
	struct dts_handle *handle;
	u64 ino = 0;

	if (!fh)
		return 0;
	mutex_lock(&dtfs_srv.handle_lock);
	handle = xa_load(&dtfs_srv.handles, fh);
	if (handle && handle->inode)
		ino = handle->inode->ino;
	mutex_unlock(&dtfs_srv.handle_lock);
	return ino;
}

/* Take a transient reference on the handle's inode for a data operation. */
int dts_handle_acquire(u64 fh, u64 ino, u64 mount_id, struct dts_inode **out,
		       u32 *open_flags)
{
	struct dts_handle *handle;

	mutex_lock(&dtfs_srv.handle_lock);
	handle = xa_load(&dtfs_srv.handles, fh);
	if (!handle || handle->mount_id != mount_id ||
	    (ino && handle->ino != ino)) {
		mutex_unlock(&dtfs_srv.handle_lock);
		return -EBADF;
	}
	*out = handle->inode;
	if (open_flags)
		*open_flags = handle->open_flags;
	refcount_inc(&handle->inode->refs);
	mutex_unlock(&dtfs_srv.handle_lock);
	return 0;
}

void dts_mount_touch(struct dts_mount *mount)
{
	if (mount)
		mount->last_seen = jiffies;
}

struct dts_mount *dts_mount_find(u64 mount_id)
{
	struct dts_mount *mount, *found = NULL;

	mutex_lock(&dtfs_srv.mount_lock);
	list_for_each_entry(mount, &dtfs_srv.mounts, node) {
		if (mount->mount_id == mount_id) {
			found = mount;
			break;
		}
	}
	mutex_unlock(&dtfs_srv.mount_lock);
	return found;
}

int dts_mount_heartbeat(u64 mount_id)
{
	struct dts_mount *mount;
	int ret = -ESTALE;

	if (!mount_id)
		return -EINVAL;
	mutex_lock(&dtfs_srv.mount_lock);
	list_for_each_entry(mount, &dtfs_srv.mounts, node) {
		if (mount->mount_id == mount_id) {
			mount->last_seen = jiffies;
			ret = 0;
			break;
		}
	}
	mutex_unlock(&dtfs_srv.mount_lock);
	return ret;
}

/* Caller holds mount_lock. */
static struct dts_tombstone *dts_tombstone_find_locked(u64 mount_id)
{
	struct dts_tombstone *tomb;

	list_for_each_entry(tomb, &dtfs_srv.tombstones, node) {
		if (tomb->mount_id == mount_id)
			return tomb;
	}
	return NULL;
}

/* Number of live mounts holding an exclusive claim (H12 gate).  Defined
 * here because mount creation/resurrection re-arms it and reclaim drops it. */
static atomic_t dts_armed_exclusive = ATOMIC_INIT(0);

struct dts_mount *dts_mount_get(u64 mount_id, u32 uid)
{
	struct dts_mount *mount;
	struct dts_tombstone *tomb;
	u64 rb_root = 0, rb_epoch = 0;
	u32 rb_flags = 0, rb_granted = 0;

	mutex_lock(&dtfs_srv.mount_lock);
	list_for_each_entry(mount, &dtfs_srv.mounts, node) {
		if (mount->mount_id == mount_id) {
			mount->last_seen = jiffies;
			mutex_unlock(&dtfs_srv.mount_lock);
			return mount;
		}
	}
	tomb = dts_tombstone_find_locked(mount_id);
	if (tomb && !tomb->expired) {
		/* ENDMOUNT tombstone: the mount ended cleanly; its id stays
		 * fenced so a stale AUTH cannot revive it.  A never-claimed
		 * record (unclaimed reclaim) carries no claim or handle state
		 * worth fencing: the same uid may drop the tombstone and
		 * re-create the record, which is what DTF1 gate walk clients
		 * rely on when they reuse one fixed mount_id across AUTH-only
		 * sessions.  Any other uid stays fenced. */
		if (!tomb->unclaimed || tomb->uid != uid) {
			mutex_unlock(&dtfs_srv.mount_lock);
			return ERR_PTR(-ESTALE);
		}
	}
	mount = kzalloc(sizeof(*mount), GFP_KERNEL);
	if (!mount) {
		mutex_unlock(&dtfs_srv.mount_lock);
		return ERR_PTR(-ENOMEM);
	}
	if (tomb && !tomb->expired) {
		list_del(&tomb->node);
		kfree(tomb);
		tomb = NULL;
	}
	if (tomb) {
		/* W7 resurrect-not-fence: the lease lapsed while the client was
		 * frozen/black-holed; the same holder is coming back with the
		 * valid token.  Drop the tombstone and re-create the record with
		 * the expired claim identity: the follow-up CLAIM is idempotent
		 * on the same root and returns the SAME epoch, so the client
		 * observes no generation move and keeps its staged/writeback
		 * state (a move would make it purge it).  The namespace data
		 * never left; the journal ring starts empty and the v2 fence
		 * accepts the client's next base_seq.  A concurrent reclaim may
		 * still be closing this mount id's old handles; a just-opened
		 * handle caught by it is a spurious EBADF the client already
		 * retries through the by-ino reopen path. */
		rb_root = tomb->claim_root;
		rb_epoch = tomb->claim_epoch;
		rb_flags = tomb->claim_flags;
		rb_granted = tomb->granted_flags;
		list_del(&tomb->node);
		kfree(tomb);
		pr_info("dtfs_srv: mount %llu resurrected after lease expiry (epoch %llu)\n",
			mount_id, rb_epoch);
	}
	mount->mount_id = mount_id;
	mount->uid = uid;
	mount->last_seen = jiffies;
	mount->claim_root = rb_root;
	mount->claim_epoch = rb_epoch;
	mount->claim_flags = rb_flags;
	mount->granted_flags = rb_granted;
	if (rb_granted & DTFS_CLAIM_GRANTED_EXCLUSIVE)
		atomic_inc(&dts_armed_exclusive);
	/* A13 H1 fail-closed unload: a live mount owns a module reference, so
	 * rmmod returns EBUSY (mount state would otherwise be destroyed under
	 * a serving client).  Released on record reclaim/expiry. */
	__module_get(THIS_MODULE);
	mount->pinned = true;
	list_add_tail(&mount->node, &dtfs_srv.mounts);
	atomic64_inc(&dtfs_srv.stats.mounts_live);
	mutex_unlock(&dtfs_srv.mount_lock);
	return mount;
}

/*
 * Exclusive-claim enforcement (H12).
 *
 * The kernel store honours the "single writer" premise the client builds its
 * dcache authority, local-first journal and cache-first fsync on: while a live
 * exclusive claim exists, no other mount may mutate anything at or below its
 * root, and no other claim whose root intersects (ancestor or descendant) may
 * be granted.  Admission and the per-op gate both key on root ancestry, and
 * the enforcement switch is what DTFS_CAP_LOCAL_META is conditioned on.
 */
/* Number of live exclusive claims, maintained on claim transitions.  It is a
 * fast-path optimization only: a stale nonzero value (a claim holder that went
 * away) merely costs the gate one snapshot scan, while the snapshot itself is
 * authoritative for liveness and ancestry. */
static DEFINE_MUTEX(dts_claim_serial);
static bool dts_claim_enforce_on = true;
module_param_named(claim_enforce, dts_claim_enforce_on, bool, 0644);
MODULE_PARM_DESC(claim_enforce,
		 "enforce exclusive-claim single-writer gating on mutating ops (H12; disabling also drops LOCAL_META from CAPS)");

bool dts_claim_enforce(void)
{
	return READ_ONCE(dts_claim_enforce_on);
}

#define DTS_CLAIM_WALK_MAX 64

/* Is @target at or below @root in the namespace?  Uses one inode reference at
 * a time and never holds mount_lock (inode lookup takes ns_lock internally),
 * so callers keep the mount_lock -> no locking inversion.  A parent chain
 * deeper than DTS_CLAIM_WALK_MAX is treated as unrelated; the bound is far
 * beyond any real tree and only weakens the gate for pathological depths. */
static bool dts_ino_under(u64 target, u64 root)
{
	u64 ino = target;
	int depth;

	if (!target || !root)
		return false;
	for (depth = 0; depth < DTS_CLAIM_WALK_MAX; depth++) {
		struct dts_inode *inode;
		u64 parent;

		if (ino == root)
			return true;
		inode = dts_inode_get(ino);
		if (!inode)
			return false;
		mutex_lock(&inode->lock);
		parent = inode->parent;
		mutex_unlock(&inode->lock);
		dts_put(inode);
		if (!parent)
			return false;
		ino = parent;
	}
	return false;
}

static bool dts_roots_related(u64 a, u64 b)
{
	return a == b || dts_ino_under(a, b) || dts_ino_under(b, a);
}

struct dts_claim_snap {
	u64 root;
	u64 mount_id;
	u32 granted;
	unsigned long last_seen;
};

/*
 * H15b/H25：按当前 claim 持有者数量动态分配快照；分配失败或两次计数不一致
 *（并发变动）重试后一律 fail-closed（-EAGAIN，由受理方拒绝授予、门禁方拒绝
 * 变更操作），并计数告警。缓冲区来自 kvmalloc_array，**所有释放点必须
 * kvfree**（H25：kfree 释放 vmalloc 内存属无效释放），且收敛到单一 cleanup
 * label。
 */
static atomic64_t dts_claim_snap_failures;

static int dts_claim_snapshot(u64 skip_mount_id, struct dts_claim_snap **out,
			      unsigned int *out_n)
{
	struct dts_claim_snap *snap = NULL;
	struct dts_mount *mount;
	unsigned int count, filled, seen, attempt;
	int rc;

	*out = NULL;
	*out_n = 0;
	for (attempt = 0; attempt < 3; attempt++) {
		mutex_lock(&dtfs_srv.mount_lock);
		count = 0;
		list_for_each_entry(mount, &dtfs_srv.mounts, node) {
			if (mount->mount_id == skip_mount_id || !mount->claim_root)
				continue;
			if (!time_before(jiffies, mount->last_seen +
					 msecs_to_jiffies(DTS_LEASE_MS)))
				continue;
			count++;
		}
		mutex_unlock(&dtfs_srv.mount_lock);
		if (!count) {
			rc = 0;		/* empty claim set */
			goto out_free;
		}
		kvfree(snap);
		snap = kvmalloc_array(count, sizeof(*snap), GFP_KERNEL);
		if (!snap) {
			rc = -EAGAIN;
			goto out_free_log;
		}
		mutex_lock(&dtfs_srv.mount_lock);
		filled = 0;
		seen = 0;
		list_for_each_entry(mount, &dtfs_srv.mounts, node) {
			if (mount->mount_id == skip_mount_id || !mount->claim_root)
				continue;
			if (!time_before(jiffies, mount->last_seen +
					 msecs_to_jiffies(DTS_LEASE_MS)))
				continue;
			seen++;
			if (filled < count) {
				snap[filled].root = mount->claim_root;
				snap[filled].mount_id = mount->mount_id;
				snap[filled].granted = mount->granted_flags;
				snap[filled].last_seen = mount->last_seen;
				filled++;
			}
		}
		mutex_unlock(&dtfs_srv.mount_lock);
		if (seen == count) {
			*out = snap;
			*out_n = count;
			return 0;
		}
		/* 并发变动：重新计数再来一轮。 */
	}
	rc = -EAGAIN;
out_free_log:
	atomic64_inc(&dts_claim_snap_failures);
	pr_warn_ratelimited("dtfs_srv: claim snapshot unstable (%u taken), failing closed\n",
			    count);
out_free:
	kvfree(snap);
	/* M8：瞬态失败必须回 -EAGAIN。客户端把「EBUSY 且 claim_done」解释为
	 * 被 fenced（ESTALE 硬错误）；-EBUSY 只保留给确定性冲突（相交持有者），
	 * 快照不稳定/内存压力属可重试瞬态（WIRE.md CLAIM 分工）。 */
	return rc;
}

int dts_claim_gate(u64 mount_id, u64 target_ino)
{
	struct dts_claim_snap *snap = NULL;
	unsigned int n, i;
	int sret;
	bool deny = false;

	if (!target_ino || !dts_claim_enforce())
		return 0;
	if (!atomic_read(&dts_armed_exclusive))
		return 0;
	sret = dts_claim_snapshot(mount_id, &snap, &n);
	if (sret)
		return sret;	/* fail-closed: deny the mutation (retryable) */
	for (i = 0; i < n; i++) {
		if (!(snap[i].granted & DTFS_CLAIM_GRANTED_EXCLUSIVE))
			continue;
		if (dts_ino_under(target_ino, snap[i].root)) {
			pr_info_ratelimited("dtfs_srv: claim gate denied ino=%llu under %llu (mount %llu)\n",
					    target_ino, snap[i].root, snap[i].mount_id);
			deny = true;
			break;
		}
	}
	kvfree(snap);
	return deny ? -EACCES : 0;
}

/* D9/L3 可观测性：记录挂载 owner 身份。首个 AUTH（新挂载）接受载荷；之后
 * 的重连——包括 kworker 上下文发起的写回/心跳重连——保留最初记录，不得
 * 被 init pidns + 内核 pid 覆写。老客户端不携带时为 0（未知）。 */
bool dts_mount_set_owner(u64 mount_id, u32 owner_pid, u64 owner_pidns,
			 bool *conflict)
{
	struct dts_mount *mount;
	bool preserved = false;

	if (conflict)
		*conflict = false;
	mutex_lock(&dtfs_srv.mount_lock);
	list_for_each_entry(mount, &dtfs_srv.mounts, node) {
		if (mount->mount_id != mount_id)
			continue;
		if (mount->owner_pid || mount->owner_pidns) {
			preserved = true;
			if (conflict &&
			    (mount->owner_pid != owner_pid ||
			     mount->owner_pidns != owner_pidns))
				*conflict = true;
			break;
		}
		mount->owner_pid = owner_pid;
		mount->owner_pidns = owner_pidns;
		break;
	}
	mutex_unlock(&dtfs_srv.mount_lock);
	return preserved;
}

int dts_claim(u64 mount_id, u64 root_ino, u32 flags,
	      struct dtfs_claim_reply *reply)
{
	struct dts_mount *mount = NULL, *other;
	struct dts_claim_snap *snap = NULL;
	unsigned int n, i;
	int sret;
	bool was_excl, now_excl;

	if (!mount_id)
		return -EINVAL;
	if (flags & ~DTFS_CLAIM_EXCLUSIVE)
		return -EINVAL;

	/* Claims are rare; one serial mutex lets the ancestry walks run outside
	 * mount_lock while still making admission atomic with the grant. */
	mutex_lock(&dts_claim_serial);
	mutex_lock(&dtfs_srv.mount_lock);
	/* Look up by mount_id under mount_lock so lease expiry/ENDMOUNT cannot
	 * leave a dangling pointer. */
	list_for_each_entry(other, &dtfs_srv.mounts, node) {
		if (other->mount_id == mount_id) {
			mount = other;
			break;
		}
	}
	if (!mount) {
		mutex_unlock(&dtfs_srv.mount_lock);
		mutex_unlock(&dts_claim_serial);
		return -ESTALE;
	}
	if (mount->claim_root == root_ino && mount->claim_epoch) {
		/* Idempotent: same (uid, mount_id) keeps its original epoch. */
		reply->epoch = cpu_to_be64(mount->claim_epoch);
		reply->lease_secs = cpu_to_be32(DTS_LEASE_MS / 1000);
		reply->granted_flags = cpu_to_be32(mount->granted_flags);
		mutex_unlock(&dtfs_srv.mount_lock);
		mutex_unlock(&dts_claim_serial);
		return 0;
	}
	mutex_unlock(&dtfs_srv.mount_lock);

	/* Admission (H12): reject intersecting claims before granting.
	 * An exclusive request conflicts with any live claim rooted at or
	 * around its root; a shared request conflicts with a live exclusive
	 * one.  Shared vs shared stays allowed. */
	if (root_ino && dts_claim_enforce()) {
		bool conflict = false;

		sret = dts_claim_snapshot(mount_id, &snap, &n);
		if (sret) {
			mutex_unlock(&dts_claim_serial);
			return sret;	/* fail-closed (H15b) */
		}
		for (i = 0; i < n; i++) {
			if (!dts_roots_related(root_ino, snap[i].root))
				continue;
			if ((flags & DTFS_CLAIM_EXCLUSIVE) ||
			    (snap[i].granted & DTFS_CLAIM_GRANTED_EXCLUSIVE)) {
				conflict = true;
				break;
			}
		}
		kvfree(snap);	/* H25: kvmalloc_array 的缓冲必须 kvfree */
		if (conflict) {
			mutex_unlock(&dts_claim_serial);
			return -EBUSY;
		}
	}

	mutex_lock(&dtfs_srv.mount_lock);
	mount = NULL;
	list_for_each_entry(other, &dtfs_srv.mounts, node) {
		if (other->mount_id == mount_id) {
			mount = other;
			break;
		}
	}
	if (!mount) {
		mutex_unlock(&dtfs_srv.mount_lock);
		mutex_unlock(&dts_claim_serial);
		return -ESTALE;
	}
	was_excl = mount->granted_flags & DTFS_CLAIM_GRANTED_EXCLUSIVE;
	mount->claim_root = root_ino;
	mount->claim_flags = flags;
	mount->granted_flags = (flags & DTFS_CLAIM_EXCLUSIVE) ?
			       DTFS_CLAIM_GRANTED_EXCLUSIVE : 0;
	now_excl = mount->granted_flags & DTFS_CLAIM_GRANTED_EXCLUSIVE;
	if (!was_excl && now_excl)
		atomic_inc(&dts_armed_exclusive);
	else if (was_excl && !now_excl)
		atomic_dec(&dts_armed_exclusive);
	/* The epoch only needs to be unique per grant; mix the mount id with
	 * the time so a re-grant after expiry is distinguishable. */
	mount->claim_epoch = (u64)jiffies ^ (mount->mount_id << 16);
	if (!mount->claim_epoch)
		mount->claim_epoch = 1;
	/* G11/H28: a new generation restarts the client's journal stream; the
	 * old stream's dedup watermark and errno ring must not leak into it. */
	mount->journal_next_seq = 0;
	mount->journal_ring_next = 0;
	memset(mount->journal_ring, 0, sizeof(mount->journal_ring));
	reply->epoch = cpu_to_be64(mount->claim_epoch);
	reply->lease_secs = cpu_to_be32(DTS_LEASE_MS / 1000);
	reply->granted_flags = cpu_to_be32(mount->granted_flags);
	mutex_unlock(&dtfs_srv.mount_lock);
	mutex_unlock(&dts_claim_serial);
	return 0;
}

/* ---- JOURNAL(42) v2 frame-generation fence (G11 W1 / H28) ----
 * All state lives on the mount record and is touched only under mount_lock
 * by mount_id, so an expiring/reclaimed mount can never be dereferenced
 * through a stale pointer.  Validation happens before any record applies:
 * a stale generation is the send-time version of H28 (the frame was built
 * under a claim epoch the server has already replaced -- its ino/dir names
 * belong to the previous generation and must not reach this namespace). */
static void dts_journal_ring_stitch(const struct dts_mount *found,
				    u64 base_seq, u64 end_seq, u32 *out_errno)
{
	u32 i;

	for (i = 0; i < DTS_JOURNAL_RING; i++) {
		const struct dts_journal_frame_rec *slot =
			&found->journal_ring[i];
		u64 slot_end = slot->base_seq + slot->count;
		u64 lo, hi, s;

		if (!slot->count || slot_end <= base_seq ||
		    slot->base_seq >= end_seq)
			continue;
		lo = max(slot->base_seq, base_seq);
		hi = min(slot_end, end_seq);
		for (s = lo; s < hi; s++)
			out_errno[s - base_seq] =
				slot->errno[s - slot->base_seq];
	}
}

int dts_journal_frame_begin(u64 mount_id, u64 frame_epoch, u64 base_seq,
			    u32 count, u32 *out_errno, u32 *skip_out)
{
	struct dts_mount *mount, *found = NULL;
	int ret = 0;

	if (skip_out)
		*skip_out = 0;
	if (base_seq > U64_MAX - (u64)count)
		return -EINVAL;
	mutex_lock(&dtfs_srv.mount_lock);
	list_for_each_entry(mount, &dtfs_srv.mounts, node) {
		if (mount->mount_id == mount_id) {
			found = mount;
			break;
		}
	}
	if (!found || !found->claim_epoch || found->claim_epoch != frame_epoch) {
		ret = -ESTALE;
		goto out;
	}
	if (found->journal_next_seq) {
		if (base_seq + count <= found->journal_next_seq) {
			/* Full replay (our response was lost): stitch the
			 * original errno vector across ring entries; records
			 * are NOT re-applied.  An evicted ring entry degrades
			 * to zero success. */
			memset(out_errno, 0, (size_t)count * sizeof(*out_errno));
			dts_journal_ring_stitch(found, base_seq,
						base_seq + count, out_errno);
			atomic64_inc(&dtfs_srv.stats.journal_replays);
			ret = 1;
			goto out;
		}
		if (base_seq < found->journal_next_seq) {
			/* Partial overlap after a lost reply where the client
			 * retried with newly appended suffix records: skip the
			 * already-applied prefix instead of fencing -EPROTO. */
			u32 skip = (u32)(found->journal_next_seq - base_seq);

			memset(out_errno, 0, (size_t)count * sizeof(*out_errno));
			dts_journal_ring_stitch(found, base_seq,
						found->journal_next_seq,
						out_errno);
			if (skip_out)
				*skip_out = skip;
			atomic64_inc(&dtfs_srv.stats.journal_replays);
			atomic64_inc(&dtfs_srv.stats.journal_v2_frames);
			ret = 0;
			goto out;
		}
		if (base_seq != found->journal_next_seq) {
			/* Forward gap: unrecoverable stream divergence. */
			ret = -EPROTO;
			goto out;
		}
	}
	atomic64_inc(&dtfs_srv.stats.journal_v2_frames);
out:
	mutex_unlock(&dtfs_srv.mount_lock);
	return ret;
}

void dts_journal_frame_done(u64 mount_id, u64 frame_epoch, u64 base_seq,
			    const u32 *errno_vec, u32 count)
{
	struct dts_mount *mount;
	struct dts_journal_frame_rec *slot;

	mutex_lock(&dtfs_srv.mount_lock);
	list_for_each_entry(mount, &dtfs_srv.mounts, node) {
		if (mount->mount_id != mount_id)
			continue;
		if (mount->claim_epoch != frame_epoch)
			break;	/* re-claimed: the new generation starts fresh */
		slot = &mount->journal_ring[mount->journal_ring_next];
		slot->base_seq = base_seq;
		slot->count = count;
		memcpy(slot->errno, errno_vec, (size_t)count * sizeof(*errno_vec));
		mount->journal_ring_next =
			(mount->journal_ring_next + 1) % DTS_JOURNAL_RING;
		mount->journal_next_seq = base_seq + count;
		break;
	}
	mutex_unlock(&dtfs_srv.mount_lock);
}

/* ---------------- A13 H2 state restore helpers ---------------- */

/* Restore one directory entry with its original cookie.  Caller holds
 * ns_lock for writing and has validated the reference closure. */
int dts_state_dirent_restore(struct dts_inode *dir, const char *name, u32 len,
			     u64 ino, u64 cookie)
{
	struct dts_dirent *de;
	int ret;

	if (!dir || dir->kind != DTS_KIND_DIR)
		return -ENOTDIR;
	ret = dts_name_valid(name, len);
	if (ret)
		return ret;
	if (dts_dirent_find(dir, name, len))
		return -EEXIST;
	de = dts_dirent_alloc(name, len, ino);
	if (IS_ERR(de))
		return PTR_ERR(de);
	de->cookie = cookie;
	dts_dirent_insert(dir, de);
	return 0;
}

int dts_state_zombie_restore(u64 ino, u32 ttl_ms)
{
	struct dts_inode *inode;
	struct dts_zombie *z;

	inode = dts_inode_get_locked(ino);
	if (!inode)
		return -ENOENT;
	z = kmalloc(sizeof(*z), GFP_KERNEL);
	if (!z) {
		dts_inode_put_locked(inode);
		return -ENOMEM;
	}
	z->ino = ino;
	z->expires = jiffies + msecs_to_jiffies(ttl_ms);
	inode->zombie_expires = z->expires;
	spin_lock(&dtfs_srv.zombie_lock);
	list_add_tail(&z->node, &dtfs_srv.zombies);
	/* The AUTHORITATIVE zombie gauge: the reaper decrements this field
	 * and /proc/dtfs-srv/stats prints it.  dtfs_srv.stats.zombies_live is
	 * only a snapshot-time mirror filled by dts_stats_snapshot(); counting
	 * here instead made imported zombies invisible and drove the live
	 * counter negative when the reaper later ran (A13 H2 zombie round-trip
	 * mismatch). */
	atomic64_inc(&dtfs_srv.zombies_live);
	spin_unlock(&dtfs_srv.zombie_lock);
	dts_inode_put(inode);	/* importer: drop only, never reap */
	return 0;
}

int dts_state_handle_restore(u64 fh, u64 ino, u64 mount_id, u32 uid,
			     u32 open_flags, bool pin)
{
	struct dts_inode *inode;
	struct dts_handle *handle;
	int ret;

	if (!fh)
		return -EINVAL;
	inode = dts_inode_get_locked(ino);
	if (!inode)
		return -ENOENT;
	if (dts_budget_reserve(sizeof(*handle))) {
		dts_inode_put(inode);
		return -EBUSY;
	}
	handle = kzalloc(sizeof(*handle), GFP_KERNEL);
	if (!handle) {
		dts_budget_release(sizeof(*handle));
		dts_inode_put_locked(inode);
		return -ENOMEM;
	}
	handle->fh = fh;
	handle->ino = ino;
	handle->mount_id = mount_id;
	handle->uid = uid;
	handle->open_flags = open_flags;
	handle->pin = pin;
	handle->inode = inode;
	mutex_lock(&dtfs_srv.handle_lock);
	if (xa_load(&dtfs_srv.handles, fh)) {
		mutex_unlock(&dtfs_srv.handle_lock);
		dts_budget_release(sizeof(*handle));
		kfree(handle);
		dts_inode_put_locked(inode);
		return -EEXIST;
	}
	ret = xa_err(xa_store(&dtfs_srv.handles, fh, handle, GFP_KERNEL));
	mutex_unlock(&dtfs_srv.handle_lock);
	if (ret) {
		dts_budget_release(sizeof(*handle));
		kfree(handle);
		dts_inode_put(inode);
		return -ENOMEM;
	}
	atomic64_inc(&dtfs_srv.stats.handles_live);
	return 0;
}

/* Restore a mount record with its original claim grant.  The record pins
 * the module exactly like a live AUTH-created mount. */
int dts_state_mount_restore(u64 mount_id, u32 uid, u64 claim_root,
			    u64 claim_epoch, u32 claim_flags, u32 granted_flags,
			    u32 owner_pid, u64 owner_pidns)
{
	struct dts_mount *mount, *other;

	mutex_lock(&dtfs_srv.mount_lock);
	list_for_each_entry(other, &dtfs_srv.mounts, node) {
		if (other->mount_id == mount_id) {
			mutex_unlock(&dtfs_srv.mount_lock);
			return -EEXIST;
		}
	}
	mount = kzalloc(sizeof(*mount), GFP_KERNEL);
	if (!mount) {
		mutex_unlock(&dtfs_srv.mount_lock);
		return -ENOMEM;
	}
	mount->mount_id = mount_id;
	mount->uid = uid;
	mount->last_seen = jiffies;
	mount->claim_root = claim_root;
	mount->claim_epoch = claim_epoch;
	mount->claim_flags = claim_flags;
	mount->granted_flags = granted_flags;
	mount->owner_pid = owner_pid;
	mount->owner_pidns = owner_pidns;
	__module_get(THIS_MODULE);
	mount->pinned = true;
	if (granted_flags & DTFS_CLAIM_GRANTED_EXCLUSIVE)
		atomic_inc(&dts_armed_exclusive);
	list_add_tail(&mount->node, &dtfs_srv.mounts);
	atomic64_inc(&dtfs_srv.stats.mounts_live);
	mutex_unlock(&dtfs_srv.mount_lock);
	return 0;
}

int dts_state_tombstone_restore(u64 mount_id, u32 ttl_ms)
{
	struct dts_tombstone *tomb;

	tomb = kzalloc(sizeof(*tomb), GFP_KERNEL);
	if (!tomb)
		return -ENOMEM;
	tomb->mount_id = mount_id;
	tomb->expires = jiffies + msecs_to_jiffies(ttl_ms);
	/* The state wire record carries no reason or claim; an imported
	 * tombstone keeps the historical fenced semantics (A13 handovers never
	 * suspend the client past its lease). */
	tomb->expired = false;
	tomb->claim_root = 0;
	tomb->claim_epoch = 0;
	tomb->claim_flags = 0;
	tomb->granted_flags = 0;
	mutex_lock(&dtfs_srv.mount_lock);
	list_add_tail(&tomb->node, &dtfs_srv.tombstones);
	mutex_unlock(&dtfs_srv.mount_lock);
	return 0;
}

/* Rollback of an imported inode: only when the table reference and the
 * importer's transient reference are all that remain. */
void dts_state_drop_inode(u64 ino)
{
	struct dts_inode *inode;

	if (ino == dtfs_srv.root_ino)
		return;
	inode = dts_inode_get_locked(ino);
	if (!inode)
		return;
	if (refcount_read(&inode->refs) != 2) {
		dts_inode_put_locked(inode);
		return;
	}
	xa_erase(&dtfs_srv.inodes, ino);
	atomic64_dec(&dtfs_srv.stats.inodes_live);
	dts_inode_free_all(inode);	/* frees data and the struct itself */
}

/* Rollback: erase an imported handle and drop its inode reference.
 * Caller holds ns_lock for writing. */
void dts_state_handle_drop(u64 fh)
{
	struct dts_handle *handle;

	mutex_lock(&dtfs_srv.handle_lock);
	handle = xa_load(&dtfs_srv.handles, fh);
	if (!handle) {
		mutex_unlock(&dtfs_srv.handle_lock);
		return;
	}
	xa_erase(&dtfs_srv.handles, fh);
	mutex_unlock(&dtfs_srv.handle_lock);
	dts_budget_release(sizeof(*handle));
	dts_inode_put(handle->inode);
	kfree(handle);
	atomic64_dec(&dtfs_srv.stats.handles_live);
}

/* Rollback: drop an imported tombstone by mount id. */
void dts_state_tombstone_drop(u64 mount_id)
{
	struct dts_tombstone *tomb, *tmp;

	mutex_lock(&dtfs_srv.mount_lock);
	list_for_each_entry_safe(tomb, tmp, &dtfs_srv.tombstones, node) {
		if (tomb->mount_id != mount_id)
			continue;
		list_del(&tomb->node);
		kfree(tomb);
	}
	mutex_unlock(&dtfs_srv.mount_lock);
}

unsigned long dts_state_mount_idle_ms(const struct dts_mount *mount)
{
	return jiffies_to_msecs(jiffies - mount->last_seen);
}

static void dts_tombstone_add(u64 mount_id, bool expired, u32 uid,
			      bool unclaimed, u64 claim_root, u64 claim_epoch,
			      u32 claim_flags, u32 granted_flags)
{
	struct dts_tombstone *tomb, *tmp;
	struct dts_tombstone *new;

	list_for_each_entry_safe(tomb, tmp, &dtfs_srv.tombstones, node) {
		if (time_after(jiffies, tomb->expires)) {
			list_del(&tomb->node);
			kfree(tomb);
		}
	}
	new = kzalloc(sizeof(*new), GFP_KERNEL);
	if (!new)
		return;
	new->mount_id = mount_id;
	new->expires = jiffies + msecs_to_jiffies(DTS_TOMBSTONE_MS);
	new->expired = expired;
	new->unclaimed = unclaimed;
	new->uid = uid;
	new->claim_root = claim_root;
	new->claim_epoch = claim_epoch;
	new->claim_flags = claim_flags;
	new->granted_flags = granted_flags;
	list_add_tail(&new->node, &dtfs_srv.tombstones);
}

/* Erase every handle of a mount.  ns_lock (write) and handle_lock are held
 * in the documented order; the temporary list keeps the puts outside the
 * handle lock. */
static void dts_mount_close_handles(u64 mount_id)
{
	struct dts_handle *handle;
	unsigned long index = 0;

	mutex_lock(&dtfs_srv.handle_lock);
	while ((handle = xa_find(&dtfs_srv.handles, &index, ULONG_MAX, XA_PRESENT))) {
		if (handle->mount_id != mount_id) {
			index++;
			continue;
		}
		xa_erase(&dtfs_srv.handles, index);
		atomic64_dec(&dtfs_srv.stats.handles_live);
		dts_budget_release(sizeof(*handle));
		dts_inode_put(handle->inode);
		kfree(handle);
		index++;
	}
	mutex_unlock(&dtfs_srv.handle_lock);
}

/*
 * Common reclaim body.  @require_expired gates on the mount lease (the
 * periodic dts_mounts_expire pass); @require_unclaimed gates on the record
 * never having completed a CLAIM.  A record with claim_epoch == 0 belongs
 * to an AUTH whose mount(2) failed before the client could use it (claim
 * conflict, transport failure): no client mount exists behind it, so the
 * fail-closed pin must not wait out the 120 s lease -- it is released as
 * soon as the last bound connection closes (dts_conn_release), which is
 * what makes rmmod deterministic after a failed mount.
 */
static bool dts_mount_reclaim_common(u64 mount_id, bool tombstone,
				     bool require_expired,
				     bool require_unclaimed)
{
	struct dts_mount *mount, *tmp;
	bool found = false;
	bool pinned = false;
	bool excl = false;
	u64 claim_root = 0, claim_epoch = 0;
	u32 claim_flags = 0, granted_flags = 0, uid = 0;

	mutex_lock(&dtfs_srv.mount_lock);
	list_for_each_entry_safe(mount, tmp, &dtfs_srv.mounts, node) {
		if (mount->mount_id != mount_id)
			continue;
		/* H1 复核：expire 收集与 reclaim 之间挂载可能续租（任何请求都会
		 * 刷新 last_seen）；按当前租约复核，仍活跃则放弃本次回收，避免
		 * 把刚续租的挂载错误拆除。 */
		if (require_expired &&
		    time_before(jiffies, mount->last_seen +
					     msecs_to_jiffies(DTS_LEASE_MS))) {
			mutex_unlock(&dtfs_srv.mount_lock);
			return false;
		}
		/* Only a never-claimed record is reclaimable here: a successful
		 * CLAIM is exactly what turns the record into a live client
		 * mount whose reconnect (W7 resurrect) must stay possible. */
		if (require_unclaimed && mount->claim_epoch) {
			mutex_unlock(&dtfs_srv.mount_lock);
			return false;
		}
		list_del(&mount->node);
		pinned = mount->pinned;
		mount->pinned = false;
		uid = mount->uid;
		claim_root = mount->claim_root;
		claim_epoch = mount->claim_epoch;
		claim_flags = mount->claim_flags;
		granted_flags = mount->granted_flags;
		excl = granted_flags & DTFS_CLAIM_GRANTED_EXCLUSIVE;
		kfree(mount);
		found = true;
		atomic64_dec(&dtfs_srv.stats.mounts_live);
		break;
	}
	if (found && tombstone)
		dts_tombstone_add(mount_id, require_expired, uid,
				  require_unclaimed, claim_root, claim_epoch,
				  claim_flags, granted_flags);
	mutex_unlock(&dtfs_srv.mount_lock);
	/* The connection-driven call is opportunistic: a record that is
	 * already gone (ENDMOUNT or lease reclaim ran first) already had its
	 * handles closed and inodes reaped by that reclaim, so skip the
	 * redundant sweep.  The explicit reclaim paths keep the H1
	 * reconciliation even when the record is missing. */
	if (!found && require_unclaimed)
		return false;
	/* The removed record's exclusive grant dies with it (the counter used
	 * to leak on expiry/ENDMOUNT and only ns_exit reconciled it).  A
	 * resurrect re-arms from the tombstone. */
	if (excl)
		atomic_dec(&dts_armed_exclusive);
	if (pinned)
		module_put(THIS_MODULE);
	/* B12: a tombstoned mount (ENDMOUNT, lease expiry or a failed mount
	 * attempt) has no client behind it any more.  Close the connections
	 * still bound to it so their threads observe EOF and release the module
	 * pins even if the peer's FIN never arrived; without this an orphaned
	 * connection wedges rmmod.  The handover rollback path passes
	 * tombstone=false and must keep the adopted sockets (the successor owns
	 * them). */
	if (tombstone) {
		/* Stability-first close census: name the mount-level close
		 * source.  Lease expiry is the A13 liveness rule working as
		 * designed (an unheartbeated mount is treated as vanished);
		 * ENDMOUNT is the client's own teardown; unclaimed is a mount
		 * attempt the client abandoned before CLAIM succeeded.  All
		 * make the bound connections observe EOF, so a window can tell
		 * them apart from a send failure or protocol error. */
		pr_info_ratelimited("dtfs_srv: mount reclaimed mount=%llu source=%s\n",
				    mount_id, require_expired ? "lease-expiry" :
				    require_unclaimed ? "unclaimed" : "endmount");
		dts_conns_drop_mount(mount_id);
	}
	/*
	 * Always reconcile handles and inodes, even when the mount record was
	 * already gone: expiry removes the record separately, and skipping the
	 * teardown there leaked every handle, inode reference and budget charge
	 * of an expired mount (H1).  close_handles() and reap are idempotent.
	 */
	down_write(&dtfs_srv.ns_lock);
	dts_mount_close_handles(mount_id);
	/* Reap any inode whose last handle just went away. */
	{
		struct dts_inode *inode;
		unsigned long index;

		xa_for_each(&dtfs_srv.inodes, index, inode)
			dts_reap_locked(inode);
	}
	up_write(&dtfs_srv.ns_lock);
	return found;
}

void dts_mount_reclaim(u64 mount_id, bool tombstone, bool require_expired)
{
	dts_mount_reclaim_common(mount_id, tombstone, require_expired, false);
}

/* Release a never-established mount record (AUTH succeeded, CLAIM never
 * granted).  Called when the record's last bound connection closes: the
 * client's mount(2) failed and tore the attempt down, so waiting out the
 * lease would only keep the module pinned.  The tombstone keeps a racing
 * AUTH on the same mount_id fenced (-ESTALE) instead of resurrecting it. */
void dts_mount_reclaim_unclaimed(u64 mount_id)
{
	dts_mount_reclaim_common(mount_id, true, false, true);
}

void dts_mounts_expire(void)
{
	struct dts_mount *mount, *tmp;
	u64 expired[16];
	unsigned int n = 0, i;

	/* Collect under the lock; the teardown itself (list_del + kfree +
	 * close_handles + reap) happens in dts_mount_reclaim() outside it, so an
	 * expired mount can never lose its handle/inode cleanup (H1). */
	mutex_lock(&dtfs_srv.mount_lock);
	list_for_each_entry_safe(mount, tmp, &dtfs_srv.mounts, node) {
		if (n >= ARRAY_SIZE(expired))
			break;
		if (time_before(jiffies, mount->last_seen + msecs_to_jiffies(DTS_LEASE_MS)))
			continue;
		expired[n++] = mount->mount_id;
	}
	mutex_unlock(&dtfs_srv.mount_lock);

	for (i = 0; i < n; i++)
		dts_mount_reclaim(expired[i], true, true);
}

/* ---------------- init / exit ---------------- */

static int dts_stats_show(struct seq_file *seq, void *v)
{
	struct dtfs_srv_stats *s = &dtfs_srv.stats;

	seq_printf(seq, "version %u\n", DTS_VERSION);
	seq_printf(seq, "root_ino %llu\n", dtfs_srv.root_ino);
	seq_printf(seq, "mem_cap %llu\n", dtfs_srv.cap_bytes);
	seq_printf(seq, "mem_used %lld\n", atomic64_read(&dtfs_srv.used_bytes));
	seq_printf(seq, "mem_peak %lld\n", atomic64_read(&s->mem_peak));
	seq_printf(seq, "inodes_live %lld\n", atomic64_read(&s->inodes_live));
	/* Effective max_inodes module parameter (the server-allocated ino
	 * ceiling SNAPSHOT(45) captures draw from) and the live allocator
	 * cursor, so an operator can see how close a capture lane is to it. */
	seq_printf(seq, "max_inodes %llu\n", dts_ino_limit);
	seq_printf(seq, "next_ino %llu\n", dtfs_srv.next_ino);
	seq_printf(seq, "zombies_live %lld\n", atomic64_read(&dtfs_srv.zombies_live));
	seq_printf(seq, "host_bw_max_pct %u\n",
		   clamp_t(unsigned int, READ_ONCE(dts_param_host_max_bw_percent),
			   1U, 100U));
	seq_printf(seq, "host_bw_link_mbps %llu\n",
		   READ_ONCE(dts_param_host_link_mbps) ?
		   (u64)READ_ONCE(dts_param_host_link_mbps) :
		   dts_detect_link_mbps(false));
	seq_printf(seq, "host_bw_effective_bps %llu\n",
		   dts_host_bw_effective_bps(false, false));
	seq_printf(seq, "host_bw_rx_bytes %lld\n",
		   atomic64_read(&dts_host_bw.rx_bytes));
	seq_printf(seq, "host_bw_tx_bytes %lld\n",
		   atomic64_read(&dts_host_bw.tx_bytes));
	seq_printf(seq, "host_bw_disk_bytes %lld\n",
		   atomic64_read(&dts_host_bw.disk_bytes));
	seq_printf(seq, "host_bw_throttle_waits %lld\n",
		   atomic64_read(&dts_host_bw.throttle_waits));
	seq_printf(seq, "host_bw_throttle_ns %lld\n",
		   atomic64_read(&dts_host_bw.throttle_ns));
	seq_printf(seq, "chunk_bytes %llu\n", dts_chunk_stat_bytes());
	seq_printf(seq, "chunk_count %llu\n", dts_chunk_stat_count());
	seq_printf(seq, "mem_payload_bytes %llu\n", dts_chunk_stat_mem_bytes());
	seq_printf(seq, "evictions %llu\n", dts_chunk_stat_evictions());
	seq_printf(seq, "evicted_bytes %llu\n", dts_chunk_stat_evicted_bytes());
	seq_printf(seq, "writebacks %llu\n", dts_chunk_stat_writebacks());
	seq_printf(seq, "writeback_failures %llu\n", dts_chunk_stat_writeback_failures());
	seq_printf(seq, "disk_full_bypass %llu\n", dts_chunk_stat_disk_full_bypass());
	seq_printf(seq, "gate_bypass %llu\n", dts_chunk_stat_gate_bypass());
	seq_printf(seq, "promotions %llu\n", dts_chunk_stat_promotions());
	seq_printf(seq, "tree_bytes_used %llu\n", dts_tree_stat_budget_used());
	seq_printf(seq, "tree_bytes_cap %llu\n", dts_tree_stat_budget_cap());
	seq_printf(seq, "tree_warned %u\n", dts_tree_stat_warned());
	seq_printf(seq, "tree_gate %llu\n", dts_tree_stat_gate_rejects());
	seq_printf(seq, "conn_buf_cap %llu\n",
		   (u64)dtfs_srv.conn_limit * DTS_FRAME_MAX);
	seq_printf(seq, "conn_buf_used %llu\n",
		   (u64)atomic64_read(&s->conns_live) * DTS_FRAME_MAX);
	seq_printf(seq, "chunk_io_errors %llu\n", dts_chunk_stat_io_errors());
	seq_printf(seq, "reclaims %llu\n", dts_chunk_stat_reclaims());
	/* Rank 6 (A10): chunk identity mode and digest-path census.  Under
	 * sha256 every hash uses a reused descriptor (reused + allocated ==
	 * calls); chunk_hash_bytes is the byte pass the digest reads. */
	seq_printf(seq, "chunk_hash_mode %s\n", dts_chunk_hash_mode());
	seq_printf(seq, "chunk_hash_bytes %llu\n", dts_chunk_stat_hash_bytes());
	seq_printf(seq, "chunk_digest_calls %llu\n", dts_chunk_stat_digest_calls());
	seq_printf(seq, "chunk_digest_reused %llu\n", dts_chunk_stat_digest_reused());
	seq_printf(seq, "chunk_digest_allocated %llu\n",
		   dts_chunk_stat_digest_allocated());
	/* A10 Rank 8 stage-1 chunk-lock census: hot rwsem acquisition time
	 * (per-CPU summed; max over CPUs), bytes copied outside the read lock,
	 * deferred/blocked final puts and reservation-preallocated stores. */
	seq_printf(seq, "chunk_rlock_ops %llu\n", dts_chunk_stat_rlock_ops());
	seq_printf(seq, "chunk_rlock_wait_ns %llu\n",
		   dts_chunk_stat_rlock_ns());
	seq_printf(seq, "chunk_rlock_wait_ns_max %llu\n",
		   dts_chunk_stat_rlock_ns_max());
	seq_printf(seq, "chunk_wlock_ops %llu\n", dts_chunk_stat_wlock_ops());
	seq_printf(seq, "chunk_wlock_wait_ns %llu\n",
		   dts_chunk_stat_wlock_ns());
	seq_printf(seq, "chunk_wlock_wait_ns_max %llu\n",
		   dts_chunk_stat_wlock_ns_max());
	seq_printf(seq, "chunk_read_unlocked_ops %llu\n",
		   dts_chunk_stat_read_unlocked_ops());
	seq_printf(seq, "chunk_read_unlocked_bytes %llu\n",
		   dts_chunk_stat_read_unlocked_bytes());
	seq_printf(seq, "chunk_put_deferred %llu\n",
		   dts_chunk_stat_put_deferred());
	seq_printf(seq, "chunk_put_blocked %llu\n",
		   dts_chunk_stat_put_blocked());
	seq_printf(seq, "chunk_store_reserved %llu\n",
		   dts_chunk_stat_store_reserved());
	/* A10 Rank 8 full-stage contention bench (test_hooks only): cumulative
	 * runs, completed store/read/put rounds and failed rounds. */
	seq_printf(seq, "chunk_bench_runs %llu\n", dts_chunk_stat_bench_runs());
	seq_printf(seq, "chunk_bench_ops %llu\n", dts_chunk_stat_bench_ops());
	seq_printf(seq, "chunk_bench_errors %llu\n",
		   dts_chunk_stat_bench_errors());
	/* Deterministic disjoint-shard proof: last overlap run's probe times. */
	seq_printf(seq, "chunk_bench_overlap_runs %llu\n",
		   dts_chunk_stat_overlap_runs());
	seq_printf(seq, "chunk_bench_overlap_errors %llu\n",
		   dts_chunk_stat_overlap_errors());
	seq_printf(seq, "chunk_bench_disjoint_ns %llu\n",
		   dts_chunk_stat_disjoint_ns());
	seq_printf(seq, "chunk_bench_same_ns %llu\n", dts_chunk_stat_same_ns());
	/* A10 Rank 11: READ replies (and bytes) sent directly from pinned
	 * chunk memory; memcopy_bytes_reply must not move for them. */
	seq_printf(seq, "chunk_reply_direct_ops %llu\n",
		   dts_chunk_stat_reply_direct_ops());
	seq_printf(seq, "chunk_reply_direct_bytes %llu\n",
		   dts_chunk_stat_reply_direct_bytes());
	{
		struct dts_cache_stats cs;

		dts_cache_stats(&cs);
		seq_printf(seq, "disk_cap %llu\n", cs.capacity_bytes);
		seq_printf(seq, "disk_used %llu\n", cs.used_bytes);
		seq_printf(seq, "disk_free %llu\n", cs.free_bytes);
		seq_printf(seq, "disk_chunks %llu\n", cs.chunks);
		seq_printf(seq, "disk_reads %llu\n", cs.reads);
		seq_printf(seq, "disk_writes %llu\n", cs.writes);
		seq_printf(seq, "disk_read_bytes %llu\n", cs.read_bytes);
		seq_printf(seq, "disk_write_bytes %llu\n", cs.write_bytes);
		seq_printf(seq, "disk_errors %llu\n", cs.errors);
		seq_printf(seq, "disk_timeouts %llu\n", cs.timeouts);
		seq_printf(seq, "disk_gated %u\n", cs.gated ? 1 : 0);
		seq_printf(seq, "disk_gate_trips %llu\n", cs.gate_trips);
		seq_printf(seq, "disk_gate_probe_ok %llu\n", cs.gate_probe_ok);
		seq_printf(seq, "disk_gate_probe_failures %llu\n",
			   cs.gate_probe_failures);
		seq_printf(seq, "index_bytes_used %llu\n", cs.index_used_bytes);
		seq_printf(seq, "index_bytes_cap %llu\n", cs.index_cap_bytes);
	}
	seq_printf(seq, "handles_live %lld\n", atomic64_read(&s->handles_live));
	/* Rank 9 (A10) lock-path observability. */
	seq_printf(seq, "inode_put_fast %lld\n",
		   atomic64_read(&s->inode_put_fast));
	seq_printf(seq, "inode_put_slow %lld\n",
		   atomic64_read(&s->inode_put_slow));
	seq_printf(seq, "handle_fast %lld\n", atomic64_read(&s->handle_fast));
	seq_printf(seq, "create_credit_hoisted %lld\n",
		   atomic64_read(&s->create_credit_hoisted));
	{
		unsigned int opi;

		for (opi = DTFS_OPCODE_MIN; opi <= DTFS_OPCODE_MAX; opi++) {
			s64 n = atomic64_read(&s->opcode_count[opi]);

			if (n)
				seq_printf(seq, "op%u %lld\n", opi, n);
		}
	}
	seq_printf(seq, "mounts_live %lld\n", atomic64_read(&s->mounts_live));
	/* D9 可观测性：逐挂载一行（仅追加，既有键语义不变）。owner_pidns 让
	 * 运维区分 pod 内 dtfs-csi 自建挂载与主机挂载（0 = 老客户端未报告）。 */
	{
		struct dts_mount *m;

		mutex_lock(&dtfs_srv.mount_lock);
		list_for_each_entry(m, &dtfs_srv.mounts, node)
			seq_printf(seq,
				   "mount id=%llu uid=%u owner_pid=%u owner_pidns=%llu claim_root=%llu claim_epoch=%llu granted=%u idle_ms=%u\n",
				   m->mount_id, m->uid, m->owner_pid,
				   m->owner_pidns, m->claim_root, m->claim_epoch,
				   m->granted_flags,
				   jiffies_to_msecs(jiffies - m->last_seen));
		mutex_unlock(&dtfs_srv.mount_lock);
	}
	seq_printf(seq, "conns_live %lld\n", atomic64_read(&s->conns_live));
	seq_printf(seq, "conns_total %lld\n", atomic64_read(&s->conns_total));
	seq_printf(seq, "park_count %lld\n", atomic64_read(&s->park_count));
	seq_printf(seq, "park_timeouts %lld\n", atomic64_read(&s->park_timeouts));
	seq_printf(seq, "park_resumes %lld\n", atomic64_read(&s->park_resumes));
	seq_printf(seq, "park_mid_frame %lld\n", atomic64_read(&s->park_mid_frame));
	seq_printf(seq, "parked_conns %d\n", atomic_read(&dtfs_srv.parked_conns));
	seq_printf(seq, "export_queue_depth %llu\n", dts_export_queue_depth());
	seq_printf(seq, "export_records %lld\n", atomic64_read(&s->export_records));
	seq_printf(seq, "export_queue_drops %lld\n",
		   atomic64_read(&s->export_queue_drops));
	seq_printf(seq, "export_baseline_required %lld\n",
		   atomic64_read(&s->export_baseline_required));
	seq_printf(seq, "export_cursor_expired %lld\n",
		   atomic64_read(&s->export_cursor_expired));
	seq_printf(seq, "export_content_reads %lld\n",
		   atomic64_read(&s->export_content_reads));
	seq_printf(seq, "export_content_bytes %lld\n",
		   atomic64_read(&s->export_content_bytes));
	seq_printf(seq, "export_content_missing %lld\n",
		   atomic64_read(&s->export_content_missing));
	seq_printf(seq, "export_durable_acks %lld\n",
		   atomic64_read(&s->export_durable_acks));
	seq_printf(seq, "export_durable_evictions %lld\n",
		   atomic64_read(&s->export_durable_evictions));
	seq_printf(seq, "auth %lld\n", atomic64_read(&s->auth));
	seq_printf(seq, "auth_fail %lld\n", atomic64_read(&s->auth_fail));
	/* D9/L3：owner 保留审计——重连 AUTH 命中既有记录的次数，以及其中
	 * 载荷与记录不一致被忽略的次数（vm-srv MARK:mount-owner-stable 用）。 */
	seq_printf(seq, "owner_keeps %lld\n", atomic64_read(&s->owner_keeps));
	seq_printf(seq, "owner_conflicts %lld\n",
		   atomic64_read(&s->owner_conflicts));
	seq_printf(seq, "lookup %lld\n", atomic64_read(&s->lookup));
	seq_printf(seq, "lookup_batches %lld\n", atomic64_read(&s->lookup_batches));
	seq_printf(seq, "ino_leases %lld\n", atomic64_read(&s->ino_leases));
	seq_printf(seq, "journal_batches %lld\n", atomic64_read(&s->journal_batches));
	seq_printf(seq, "journal_items %lld\n", atomic64_read(&s->journal_items));
	seq_printf(seq, "journal_v2_frames %lld\n",
		   atomic64_read(&s->journal_v2_frames));
	seq_printf(seq, "journal_replays %lld\n",
		   atomic64_read(&s->journal_replays));
	seq_printf(seq, "journal_fenced %lld\n", atomic64_read(&s->journal_fenced));
	seq_printf(seq, "journal_conflicts %lld\n",
		   atomic64_read(&s->journal_conflicts));
	seq_printf(seq, "lookup_batch_items %lld\n", atomic64_read(&s->lookup_batch_items));
	seq_printf(seq, "lookup_open %lld\n", atomic64_read(&s->lookup_open));
	seq_printf(seq, "getattr %lld\n", atomic64_read(&s->getattr));
	seq_printf(seq, "readdir %lld\n", atomic64_read(&s->readdir));
	seq_printf(seq, "create %lld\n", atomic64_read(&s->create));
	seq_printf(seq, "open %lld\n", atomic64_read(&s->open));
	seq_printf(seq, "close %lld\n", atomic64_read(&s->close));
	seq_printf(seq, "read_ops %lld\n", atomic64_read(&s->read_ops));
	seq_printf(seq, "read_bytes %lld\n", atomic64_read(&s->read_bytes));
	seq_printf(seq, "read_batches %lld\n", atomic64_read(&s->read_batches));
	seq_printf(seq, "write_ops %lld\n", atomic64_read(&s->write_ops));
	seq_printf(seq, "write_bytes %lld\n", atomic64_read(&s->write_bytes));
	seq_printf(seq, "write_batches %lld\n", atomic64_read(&s->write_batches));
	/* W2: largest inbound WRITE/WRITE_BATCH frame payload (1 MiB legacy,
	 * up to 4 MiB after the client negotiated DTFS_CAP_WRITE_FRAME_4M). */
	seq_printf(seq, "write_frame_max %lld\n",
		   atomic64_read(&s->write_frame_max));
	seq_printf(seq, "setattr %lld\n", atomic64_read(&s->setattr));
	seq_printf(seq, "unlink %lld\n", atomic64_read(&s->unlink));
	seq_printf(seq, "rename %lld\n", atomic64_read(&s->rename));
	seq_printf(seq, "link %lld\n", atomic64_read(&s->link));
	seq_printf(seq, "symlink %lld\n", atomic64_read(&s->symlink));
	seq_printf(seq, "readlink %lld\n", atomic64_read(&s->readlink));
	seq_printf(seq, "statfs %lld\n", atomic64_read(&s->statfs));
	seq_printf(seq, "fsync %lld\n", atomic64_read(&s->fsync_ops));
	/* A01-C2: the effective durability policy of this server (see the
	 * read-only `fsync` module parameter): FSYNC is memory-visible and the
	 * disk tier is a cache, so no server-side durable mode exists today. */
	seq_printf(seq, "fsync_mode memory\n");
	seq_printf(seq, "heartbeat %lld\n", atomic64_read(&s->heartbeat));
	seq_printf(seq, "endmount %lld\n", atomic64_read(&s->endmount));
	seq_printf(seq, "claim %lld\n", atomic64_read(&s->claim));
	seq_printf(seq, "caps %lld\n", atomic64_read(&s->caps));
	/* PRD digest-xattr (D01): server-authoritative invalidation.  The name
	 * is the effective module parameter (empty = inert). */
	seq_printf(seq, "digest_xattr_drops %lld\n",
		   atomic64_read(&s->digest_xattr_drops));
	seq_printf(seq, "digest_xattr_gen_rejects %lld\n",
		   atomic64_read(&s->digest_xattr_gen_rejects));
	seq_printf(seq, "digest_xattr_name %s\n", dts_param_digest_xattr_name);
	seq_printf(seq, "journal_xattr_sets %lld\n",
		   atomic64_read(&s->journal_xattr_sets));
	seq_printf(seq, "journal_xattr_errors %lld\n",
		   atomic64_read(&s->journal_xattr_errors));
	seq_printf(seq, "prefetch_ops %lld\n", atomic64_read(&s->prefetch_ops));
	seq_printf(seq, "prefetch_dirs %lld\n", atomic64_read(&s->prefetch_dirs));
	seq_printf(seq, "prefetch_entries %lld\n",
		   atomic64_read(&s->prefetch_entries));
	seq_printf(seq, "prefetch_hot %lld\n", atomic64_read(&s->prefetch_hot));
	seq_printf(seq, "prefetch_cursors_live %u\n", dts_pf_cursors_live());
	seq_printf(seq, "snapshots_live %lld\n", atomic64_read(&s->snapshots_live));
	seq_printf(seq, "snapshot_inodes %lld\n", atomic64_read(&s->snapshot_inodes));
	seq_printf(seq, "snapshot_creates %lld\n", atomic64_read(&s->snapshot_creates));
	seq_printf(seq, "snapshot_clones %lld\n", atomic64_read(&s->snapshot_clones));
	seq_printf(seq, "snapshot_deletes %lld\n", atomic64_read(&s->snapshot_deletes));
	seq_printf(seq, "snapshot_list_ops %lld\n", atomic64_read(&s->snapshot_list_ops));
	/* A11-C3 server-side memory-copy accounting (bytes per copy site on the
	 * write/RMW/read-chunk paths; see dts_memcopy_account()).  /proc-only:
	 * the netlink STATS ABI and the KEP STATS payload are frozen. */
	seq_printf(seq, "memcopy_bytes %lld\n",
		   atomic64_read(&s->memcopy_bytes));
	seq_printf(seq, "memcopy_bytes_recv %lld\n",
		   atomic64_read(&s->memcopy_bytes_recv));
	seq_printf(seq, "memcopy_bytes_rmw %lld\n",
		   atomic64_read(&s->memcopy_bytes_rmw));
	seq_printf(seq, "memcopy_bytes_chunk %lld\n",
		   atomic64_read(&s->memcopy_bytes_chunk));
	seq_printf(seq, "memcopy_bytes_reply %lld\n",
		   atomic64_read(&s->memcopy_bytes_reply));
	seq_printf(seq, "memcopy_ops %lld\n",
		   atomic64_read(&s->memcopy_ops));
	seq_printf(seq, "memcopy_ops_recv %lld\n",
		   atomic64_read(&s->memcopy_ops_recv));
	seq_printf(seq, "memcopy_ops_rmw %lld\n",
		   atomic64_read(&s->memcopy_ops_rmw));
	seq_printf(seq, "memcopy_ops_chunk %lld\n",
		   atomic64_read(&s->memcopy_ops_chunk));
	seq_printf(seq, "memcopy_ops_reply %lld\n",
		   atomic64_read(&s->memcopy_ops_reply));
	/* A10-C1 per-extent write buffer: caps, live gauges and the census that
	 * shows the RMW amplification drop (buffered bytes absorbed vs flushes
	 * actually stored, and the one-time old-chunk loads). */
	seq_printf(seq, "wbuf_bytes_cap %llu\n",
		   (unsigned long long)dts_tree_wbuf_cap());
	seq_printf(seq, "wbuf_inode_bytes_cap %llu\n",
		   (unsigned long long)dts_tree_wbuf_inode_cap());
	seq_printf(seq, "wbuf_bytes_used %llu\n",
		   (unsigned long long)dts_tree_wbuf_bytes_used());
	seq_printf(seq, "wbuf_buffers_live %llu\n",
		   (unsigned long long)dts_tree_wbuf_buffers_live());
	seq_printf(seq, "wbuf_buffered_bytes %lld\n",
		   atomic64_read(&s->wbuf_buffered_bytes));
	seq_printf(seq, "wbuf_flushes %lld\n",
		   atomic64_read(&s->wbuf_flushes));
	seq_printf(seq, "wbuf_flushed_bytes %lld\n",
		   atomic64_read(&s->wbuf_flushed_bytes));
	seq_printf(seq, "wbuf_loads %lld\n",
		   atomic64_read(&s->wbuf_loads));
	seq_printf(seq, "wbuf_load_bytes %lld\n",
		   atomic64_read(&s->wbuf_load_bytes));
	seq_printf(seq, "wbuf_evictions %lld\n",
		   atomic64_read(&s->wbuf_evictions));
	seq_printf(seq, "wbuf_evicted_bytes %lld\n",
		   atomic64_read(&s->wbuf_evicted_bytes));
	seq_printf(seq, "wbuf_fallbacks %lld\n",
		   atomic64_read(&s->wbuf_fallbacks));
	seq_printf(seq, "wbuf_discards %lld\n",
		   atomic64_read(&s->wbuf_discards));
	for (u32 oi = 0; oi <= DTFS_OPCODE_MAX; oi++) {
		s64 n = atomic64_read(&dts_opcode_err[oi]);

		if (n)
			seq_printf(seq, "operr_%u %lld\n", oi, n);
	}
	/* D1 收尾：opcode×errno 骨架（行序 WRITE/WRITE_BATCH/META_BATCH/CLONE，
	 * class 序 EBUSY/ENOMEM/EIO/EACCES/OTHER）。 */
	{
		static const char *const opn[DTS_OP_ERRNO_OPS] = {
			"10", "32", "35", "38",
		};
		static const char *const clsn[DTS_OP_ERRNO_CLASSES] = {
			"ebusy", "enomem", "eio", "eacces", "other",
		};
		u32 op, cls;

		for (op = 0; op < DTS_OP_ERRNO_OPS; op++)
			for (cls = 0; cls < DTS_OP_ERRNO_CLASSES; cls++) {
				s64 n = atomic64_read(&dts_op_errno[op][cls]);

				if (n)
					seq_printf(seq, "op_errno_%s_%s %lld\n",
						   opn[op], clsn[cls], n);
			}
	}
	seq_printf(seq, "unknown_op %lld\n", atomic64_read(&s->unknown_op));
	seq_printf(seq, "bad_frame %lld\n", atomic64_read(&s->bad_frame));
	seq_printf(seq, "op_errors %lld\n", atomic64_read(&s->op_errors));
	seq_printf(seq, "err_ebusy %lld\n", atomic64_read(&s->err_ebusy));
	seq_printf(seq, "err_ebadf %lld\n", atomic64_read(&s->err_ebadf));
	seq_printf(seq, "err_enomem %lld\n", atomic64_read(&s->err_enomem));
	seq_printf(seq, "err_enoent %lld\n", atomic64_read(&s->err_enoent));
	seq_printf(seq, "err_other %lld\n", atomic64_read(&s->err_other));
	seq_printf(seq, "conn_drops %lld\n", atomic64_read(&s->conn_drops));
	seq_printf(seq, "budget_waits %lld\n", atomic64_read(&s->budget_waits));
	seq_printf(seq, "budget_timeouts %lld\n", atomic64_read(&s->budget_timeouts));
	/* Transport byte census (A11 NETWORK_RE): full frame bytes on accepted
	 * client connections, 56-byte headers included. */
	seq_printf(seq, "wire_rx_bytes %lld\n",
		   atomic64_read(&s->wire_rx_bytes));
	seq_printf(seq, "wire_tx_bytes %lld\n",
		   atomic64_read(&s->wire_tx_bytes));
	seq_printf(seq, "chunk_mag_bytes %llu\n", dts_chunk_stat_mag_bytes());
	seq_printf(seq, "module_version %s\n",
		   THIS_MODULE->version ? THIS_MODULE->version : "0.2.1");
	return 0;
}

/* ---- B13 hot manifest (mount-prefetch heat source) ------------------
 *
 * The recent-read sketch (proto.c dts_hot_note) is the single heat store;
 * this /proc view exposes a bounded, ranked manifest the client can read at
 * mount time when the server is local: hot FILES (regular inodes, with
 * sizes and recent-read counts, ranked by the sketch) and hot DIRECTORIES
 * (each hot file contributes its recent count to its parent, so the client
 * gets the directory structure worth warming first).  The format is
 * deliberately simple and fail-open (an empty/absent manifest leaves the
 * client on its current behaviour):
 *
 *   version 1
 *   hotspots <n>
 *   f <ino> <size> <recent>
 *   ...
 *   hotdirs <m>
 *   d <ino> <size> <recent>
 *   ...
 *
 * hot_manifest_max bounds each section (0 = empty manifest).  Reads are
 * advisory: sizes are sampled under the inode lock, and an inode reaped
 * between the sketch scan and the resolve is skipped.
 */
static unsigned int dts_param_hot_manifest_max = 256;
module_param_named(hot_manifest_max, dts_param_hot_manifest_max, uint, 0644);
MODULE_PARM_DESC(hot_manifest_max,
		 "bound on each /proc/dtfs-srv/hot_manifest section (0 = empty, max 4096)");

#define DTS_HOT_MANIFEST_CAP 4096U

struct dts_hot_manifest_row {
	u64 ino;
	u64 size;
	u64 recent;
};

static int dts_hot_manifest_row_cmp(const void *a, const void *b)
{
	const struct dts_hot_manifest_row *x = a, *y = b;

	if (x->recent != y->recent)
		return x->recent > y->recent ? -1 : 1;
	if (x->ino == y->ino)
		return 0;
	return x->ino < y->ino ? -1 : 1;
}

static int dts_hot_manifest_show(struct seq_file *seq, void *v)
{
	struct dts_hot_manifest_entry *snap;
	struct dts_hot_manifest_row *files, *dirs;
	u32 max = min_t(u32, READ_ONCE(dts_param_hot_manifest_max),
			DTS_HOT_MANIFEST_CAP);
	u32 n, i, nf = 0, nd = 0;
	int ret;

	if (!max)
		goto empty;
	snap = kvmalloc_array(max, sizeof(*snap), GFP_KERNEL);
	files = kvmalloc_array(max, sizeof(*files), GFP_KERNEL);
	dirs = kvmalloc_array(max, sizeof(*dirs), GFP_KERNEL);
	if (!snap || !files || !dirs) {
		kvfree(snap);
		kvfree(files);
		kvfree(dirs);
		/* Fail closed: a real allocation failure must not render as
		 * "hotspots 0" (a local client trusts the manifest at mount
		 * time); let the read() return -ENOMEM instead. */
		return -ENOMEM;
	}
	ret = dts_hot_manifest_snapshot(snap, max, &n);
	if (ret) {
		kvfree(snap);
		kvfree(files);
		kvfree(dirs);
		return ret;
	}
	seq_printf(seq, "version 1\n");
	down_read(&dtfs_srv.ns_lock);
	for (i = 0; i < n; i++) {
		struct dts_inode *inode;
		u64 size, recent;
		u32 kind, j;

		inode = dts_inode_get_locked(snap[i].ino);
		if (!inode)
			continue;
		kind = inode->kind;
		mutex_lock(&inode->lock);
		size = inode->size;
		mutex_unlock(&inode->lock);
		recent = snap[i].recent;
		if (kind == DTS_KIND_REG) {
			struct dts_inode *parent = NULL;

			if (nf < max) {
				files[nf].ino = snap[i].ino;
				files[nf].size = size;
				files[nf].recent = recent;
				nf++;
			}
			parent = dts_inode_get_locked(inode->parent);
			if (parent) {
				/* Aggregate child heat onto the parent directory. */
				for (j = 0; j < nd; j++)
					if (dirs[j].ino == parent->ino)
						break;
				if (j < nd) {
					dirs[j].recent += recent;
				} else if (nd < max) {
					dirs[nd].ino = parent->ino;
					dirs[nd].recent = recent;
					mutex_lock(&parent->lock);
					dirs[nd].size = parent->size;
					mutex_unlock(&parent->lock);
					nd++;
				}
				/* ns_lock is held for READING here: drop the
				 * reference without the write-locked reaper
				 * (the readdir pattern). */
				refcount_dec(&parent->refs);
			}
		} else if (kind == DTS_KIND_DIR && nd < max) {
			dirs[nd].ino = snap[i].ino;
			dirs[nd].size = size;
			dirs[nd].recent = recent;
			nd++;
		}
		refcount_dec(&inode->refs);
	}
	up_read(&dtfs_srv.ns_lock);
	kvfree(snap);
	sort(files, nf, sizeof(*files), dts_hot_manifest_row_cmp, NULL);
	sort(dirs, nd, sizeof(*dirs), dts_hot_manifest_row_cmp, NULL);
	seq_printf(seq, "hotspots %u\n", nf);
	for (i = 0; i < nf; i++)
		seq_printf(seq, "f %llu %llu %llu\n", files[i].ino,
			   files[i].size, files[i].recent);
	seq_printf(seq, "hotdirs %u\n", nd);
	for (i = 0; i < nd; i++)
		seq_printf(seq, "d %llu %llu %llu\n", dirs[i].ino,
			   dirs[i].size, dirs[i].recent);
	kvfree(files);
	kvfree(dirs);
	return 0;
empty:
	seq_printf(seq, "version 1\n");
	seq_printf(seq, "hotspots 0\n");
	seq_printf(seq, "hotdirs 0\n");
	return 0;
}

/* L3 vm-srv 回归：写任意内容到 /proc/dtfs-srv/drop_conns（仅 test_hooks=1
 * 时创建）即关闭所有现存客户端连接，listener 保持监听。客户端随后在各自
 * 当前上下文重连并重发 AUTH；回归据此断言 owner 身份不被重连改写。 */
static ssize_t dts_drop_conns_write(struct file *file, const char __user *ubuf,
				    size_t len, loff_t *pos)
{
	dts_drop_conns();
	return len;
}

static const struct proc_ops dts_drop_conns_proc_ops = {
	.proc_write = dts_drop_conns_write,
};

/* ---- A13 H1 fail-closed unload ---- */

void dts_conn_pins_waive(void);	/* proto.c */

/* Drop every mount module pin, then the connection pins (proto.c).  Only
 * reachable through the test_hooks waive_pins proc file: the H28 vm-srv
 * phase needs the server module to disappear while a client mount still
 * holds connections, which the pins make impossible by design (that
 * impossibility is itself the H1 negative test). */
void dts_pins_waive(void)
{
	struct dts_mount *mount;

	mutex_lock(&dtfs_srv.mount_lock);
	list_for_each_entry(mount, &dtfs_srv.mounts, node) {
		if (mount->pinned) {
			mount->pinned = false;
			module_put(THIS_MODULE);
		}
	}
	mutex_unlock(&dtfs_srv.mount_lock);
	dts_conn_pins_waive();
	pr_warn("dtfs_srv: test hook waived all module pins; rmmod is now possible with live state\n");
}

static ssize_t dts_waive_pins_write(struct file *file, const char __user *ubuf,
				    size_t len, loff_t *pos)
{
	dts_pins_waive();
	return len;
}

static const struct proc_ops dts_waive_pins_proc_ops = {
	.proc_write = dts_waive_pins_write,
};

/* A13 H1 park gate test hook: "park <ms>" parks the service at request
 * boundaries (bounded wait), "resume" releases.  The arbiter drives the same
 * dts_server_park()/dts_server_resume() entry points in production. */
static ssize_t dts_park_write(struct file *file, const char __user *ubuf,
			      size_t len, loff_t *pos)
{
	char buf[32];
	size_t n = min(len, sizeof(buf) - 1);
	unsigned int ms = 0;

	if (copy_from_user(buf, ubuf, n))
		return -EFAULT;
	buf[n] = '\0';
	if (!strncmp(buf, "resume", 6)) {
		dts_server_resume();
		return (ssize_t)len;
	}
	if (sscanf(buf, "park %u", &ms) == 1 || !strncmp(buf, "park", 4)) {
		int ret = dts_server_park(ms);

		return ret ? ret : (ssize_t)len;
	}
	return -EINVAL;
}

static const struct proc_ops dts_park_proc_ops = {
	.proc_write = dts_park_write,
};

/* A10 Rank 8 full-stage contention hooks (test_hooks only, both in
 * dtfs_srv_chunk.c):
 *   "run <threads> <ops>"  kernel-thread store/read/put hammer; blocks until
 *                          every worker finished, -EIO on any bad round;
 *   "overlap <hold_ms>"    deterministic disjoint-vs-same-shard admission
 *                          probe; results in the chunk_bench_* proc keys.
 */
static ssize_t dts_chunkbench_write(struct file *file, const char __user *ubuf,
				    size_t len, loff_t *pos)
{
	char buf[32];
	size_t n = min(len, sizeof(buf) - 1);
	unsigned int threads = 0, ops = 0, hold_ms = 0;
	u32 mismatches = 0;
	u64 disjoint_ns = 0, same_ns = 0;
	int ret;

	if (copy_from_user(buf, ubuf, n))
		return -EFAULT;
	buf[n] = '\0';
	if (sscanf(buf, "overlap %u", &hold_ms) == 1) {
		ret = dts_chunk_bench_overlap(hold_ms, &disjoint_ns, &same_ns);
		return ret ? ret : (ssize_t)len;
	}
	if (sscanf(buf, "run %u %u", &threads, &ops) != 2)
		return -EINVAL;
	ret = dts_chunk_bench(threads, ops, &mismatches);
	if (ret)
		return ret;
	if (mismatches)
		return -EIO;
	return (ssize_t)len;
}

static const struct proc_ops dts_chunkbench_proc_ops = {
	.proc_write = dts_chunkbench_write,
};

int dts_ns_init(void)
{
	struct dts_inode *root;
	struct timespec64 now;

	init_rwsem(&dtfs_srv.ns_lock);
	xa_init(&dtfs_srv.inodes);
	mutex_init(&dtfs_srv.handle_lock);
	xa_init(&dtfs_srv.handles);
	mutex_init(&dtfs_srv.mount_lock);
	INIT_LIST_HEAD(&dtfs_srv.mounts);
	INIT_LIST_HEAD(&dtfs_srv.tombstones);
	mutex_init(&dtfs_srv.conn_lock);
	INIT_LIST_HEAD(&dtfs_srv.conns);
	init_waitqueue_head(&dtfs_srv.budget_wait);
	init_waitqueue_head(&dtfs_srv.conn_wait);
	init_waitqueue_head(&dtfs_srv.park_wake);
	atomic_set(&dtfs_srv.park_requested, 0);
	atomic_set(&dtfs_srv.parked_conns, 0);
	atomic_set(&dtfs_srv.park_stop, 0);
	atomic64_set(&dtfs_srv.used_bytes, 0);
	dtfs_srv.cap_bytes = max_t(u64, (u64)dts_param_max_bytes, 16UL << 20);
	dts_ino_limit = clamp_val((u64)dts_param_max_inodes,
				  (u64)DTS_MAX_INODES_MIN,
				  (u64)DTS_MAX_INODES_MAX);
	dtfs_srv.next_ino = DTS_ROOT_INO + 1;
	atomic64_set(&dtfs_srv.lease_cursor, DTFS_INO_LEASE_BASE);
	dtfs_srv.next_fh = 1;
	atomic64_set(&dtfs_srv.dirent_seq, 0);
	dtfs_srv.root_ino = DTS_ROOT_INO;
	dtfs_srv.conn_limit = clamp_val(dts_param_max_conns, 1U, DTS_MAX_CONNS_MAX);

	root = dts_inode_alloc(DTS_KIND_DIR, 0777, 0, 0);
	if (IS_ERR(root))
		return PTR_ERR(root);
	root->ino = DTS_ROOT_INO;
	root->nlink = 2;
	root->parent = 0;
	ktime_get_real_ts64(&now);
	root->atime_ns = timespec64_to_ns(&now);
	root->mtime_ns = root->atime_ns;
	root->ctime_ns = root->atime_ns;
	if (xa_err(xa_store(&dtfs_srv.inodes, DTS_ROOT_INO, root, GFP_KERNEL))) {
		dts_inode_free_all(root);
		return -ENOMEM;
	}
	atomic64_inc(&dtfs_srv.stats.inodes_live);
	INIT_DELAYED_WORK(&dts_lease_work, dts_lease_fn);
	queue_delayed_work(system_unbound_wq, &dts_lease_work,
			   msecs_to_jiffies(10000));
	return 0;
}

void dts_ns_exit(void)
{
	struct dts_inode *inode;
	struct dts_handle *handle;
	struct dts_mount *mount, *mtmp;
	struct dts_tombstone *tomb, *tmp;
	unsigned long index;

	cancel_delayed_work_sync(&dts_lease_work);
	/* Any handle left over means a client did not ENDMOUNT; free it so the
	 * accounting and the module unload stay clean. */
	index = 0;
	while ((handle = xa_find(&dtfs_srv.handles, &index, ULONG_MAX, XA_PRESENT))) {
		xa_erase(&dtfs_srv.handles, index);
		atomic64_dec(&dtfs_srv.stats.handles_live);
		dts_budget_release(sizeof(*handle));
		kfree(handle);
		index++;
	}
	list_for_each_entry_safe(mount, mtmp, &dtfs_srv.mounts, node) {
		bool pinned = mount->pinned;
		bool excl = mount->granted_flags & DTFS_CLAIM_GRANTED_EXCLUSIVE;

		list_del(&mount->node);
		kfree(mount);
		/* A13 H3: ns_exit also runs from a retired slot's teardown
		 * (handover/abort), where live mount records still hold their
		 * fail-closed module pins; a normal module exit only reaches
		 * here once no pin exists (or the test waiver cleared them). */
		if (pinned)
			module_put(THIS_MODULE);
		if (excl)
			atomic_dec(&dts_armed_exclusive);
	}
	xa_for_each(&dtfs_srv.inodes, index, inode)
		dts_inode_free_all(inode);
	xa_destroy(&dtfs_srv.inodes);
	xa_destroy(&dtfs_srv.handles);
	list_for_each_entry_safe(tomb, tmp, &dtfs_srv.tombstones, node) {
		list_del(&tomb->node);
		kfree(tomb);
	}
	if (atomic64_read(&dtfs_srv.used_bytes))
		pr_warn("dtfs_srv: budget leak at unload: %lld bytes\n",
			atomic64_read(&dtfs_srv.used_bytes));
}

/* ---------------- control channel backing entries ---------------- */
/*
 * dtfs_srv_control.c 的 netlink START/STOP/GET_STATS 绑定到这里；热配置只覆盖
 * 模块参数层可安全变更的部分：监听地址/端口与 token（首次配置），预算容量在
 * 运行期不可改（EBUSY），留待 M4 的预算热调。
 */
int dts_start_listener(u32 port, const char *bind_addr, const char *token,
		       u64 max_bytes)
{
	static char hot_bind[64];
	static char hot_token[DTFS_SRV_TOKEN_MAX];
	size_t len;

	if (dtfs_srv.listener || dtfs_srv.accept_task)
		return -EALREADY;
	if (!port)
		return -EINVAL;
	if (max_bytes && max_bytes != dtfs_srv.cap_bytes)
		return -EBUSY;
	if (token && token[0]) {
		if (dts_param_auth_token && dts_param_auth_token[0] &&
		    strcmp(token, dts_param_auth_token))
			return -EACCES;
		len = strlen(token);
		if (len >= sizeof(hot_token))
			return -EINVAL;
		memcpy(hot_token, token, len + 1);
		dts_param_auth_token = hot_token;
	}
	if (bind_addr && bind_addr[0]) {
		len = strlen(bind_addr);
		if (len >= sizeof(hot_bind))
			return -EINVAL;
		memcpy(hot_bind, bind_addr, len + 1);
		dts_param_bind_addr = hot_bind;
	}
	dts_param_port = port;
	return dts_server_start();
}

void dts_stop_listener(void)
{
	dts_server_stop();
}

void dts_stats_snapshot(struct dtfs_srv_stats *out)
{
	*out = dtfs_srv.stats;
	atomic64_set(&out->chunk_bytes, dts_chunk_stat_bytes());
	atomic64_set(&out->chunk_count, dts_chunk_stat_count());
	atomic64_set(&out->zombies_live,
		     atomic64_read(&dtfs_srv.zombies_live));
}

/* ---------------- zombie reaper ---------------- */
/*
 * nlink==0 的 inode 在宽限期内继续留在 inode 表里按 ino 可达：overlayfs 的
 * copy-up/flush 会在 rename-over 之后按 ino 重开旧文件，立即回收会让这种
 * OPEN(ino) 得到 ENOENT（dpkg 的 close(2) ENOENT 回归）。宽限到期后由
 * delayed work 统一回收；期间有句柄/被重新链接则自动续命。
 */
static void dts_zombie_drain(struct list_head *dead)
{
	while (!list_empty(dead)) {
		struct dts_inode *inode;
		struct dts_zombie *z;

		z = list_first_entry(dead, struct dts_zombie, node);
		list_del(&z->node);
		down_write(&dtfs_srv.ns_lock);
		inode = xa_load(&dtfs_srv.inodes, z->ino);
		if (inode && inode->nlink == 0 &&
		    refcount_read(&inode->refs) == 1) {
			inode->zombie_expires = 0;
			dts_export_tombstone(inode->ino, inode->generation);
			xa_erase(&dtfs_srv.inodes, inode->ino);
			dts_inode_free_data(inode);
			dts_budget_release(sizeof(*inode));
			atomic64_dec(&dtfs_srv.stats.inodes_live);
			dts_inode_put(inode);
		} else if (inode) {
			/* 被重新链接或有句柄：重新标记，等下一次 reap 决策。 */
			inode->zombie_expires = 0;
		}
		up_write(&dtfs_srv.ns_lock);
		kfree(z);
	}
}

static void dts_zombie_workfn(struct work_struct *work)
{
	LIST_HEAD(dead);
	struct dts_zombie *z, *tmp;

	spin_lock(&dtfs_srv.zombie_lock);
	list_for_each_entry_safe(z, tmp, &dtfs_srv.zombies, node) {
		if (time_after_eq(jiffies, z->expires)) {
			list_move_tail(&z->node, &dead);
			atomic64_dec(&dtfs_srv.zombies_live);
		}
	}
	spin_unlock(&dtfs_srv.zombie_lock);
	dts_zombie_drain(&dead);
	queue_delayed_work(system_unbound_wq, &dtfs_srv.zombie_work,
			   msecs_to_jiffies(5000));
}

static int __init dtfs_srv_init(void)
{
	int ret;

	memset(&dts_host_bw, 0, sizeof(dts_host_bw));
	dts_detect_link_mbps(true);

	/* Validate/cache the immutable digest-xattr name before any data path
	 * can run (module params are already set at this point). */
	dts_digest_xattr_init();
	ret = dts_ns_init();
	if (ret)
		return ret;
	ret = dts_cache_init();
	if (ret)
		goto fail_cache;
	INIT_LIST_HEAD(&dtfs_srv.zombies);
	spin_lock_init(&dtfs_srv.zombie_lock);
	INIT_DELAYED_WORK(&dtfs_srv.zombie_work, dts_zombie_workfn);
	ret = dts_chunk_init();
	if (ret)
		goto fail_chunk;
	ret = dts_tree_init();
	if (ret)
		goto fail_tree;
	ret = dts_usage_init();
	if (ret)
		goto fail_usage;
	ret = dts_snap_module_init();
	if (ret)
		goto fail_snap;
	ret = dts_export_init();
	if (ret)
		goto fail_export;
	/* A13 H3: a loaded arbiter makes this module a managed slot: it does
	 * not own genl/proc/dev and does not open a listener on its own; the
	 * arbiter probes, starts and later hands it control. */
	if (dts_param_managed != 0 && dts_slot_arbiter_present()) {
		dts_slot.managed = true;
		pr_info("dtfs_srv: hot-upgrade arbiter present, managed slot mode\n");
	} else if (dts_param_managed > 0) {
		ret = -ENODEV;
		goto fail_control;
	}
	if (!dts_slot.managed) {
		ret = dts_control_init();
		if (ret)
			goto fail_control;
		dtfs_srv.proc_dir = proc_mkdir("dtfs-srv", NULL);
		if (dtfs_srv.proc_dir) {
			proc_create_single("stats", 0444, dtfs_srv.proc_dir, dts_stats_show);
			/* B13 hot manifest: bounded ranked hot files/dirs for the
			 * client's mount-time prefetch heat source (fail-open). */
			proc_create_single("hot_manifest", 0444, dtfs_srv.proc_dir,
					   dts_hot_manifest_show);
			/* L3 回归设施：只在 test_hooks=1（vm-srv 冒烟）时暴露强制断连。 */
			if (dts_param_test_hooks) {
				proc_create("drop_conns", 0200, dtfs_srv.proc_dir,
					    &dts_drop_conns_proc_ops);
				/* A13 H1：H28 场景需要让模块在客户端仍有连接时消失
				 * （模拟服务器崩溃/重启），而 mount/conn pin 按设计
				 * 拒绝这种卸载——pin 负向用例先证明 EBUSY，再用本
				 * 钩子豁免。仅测试镜像启用。 */
				proc_create("waive_pins", 0200, dtfs_srv.proc_dir,
					    &dts_waive_pins_proc_ops);
				/* A13 H1：park/resume 门（park-before-recv 骨架）。 */
				proc_create("park", 0200, dtfs_srv.proc_dir,
					    &dts_park_proc_ops);
				/* A10 Rank 8 满阶：内核线程 chunk-store 争用
				 * 台架（单一锁 vs 分片锁的 admission wait 对比，
				 * 见 dtfs_srv_chunk.c）。 */
				proc_create("chunkbench", 0200, dtfs_srv.proc_dir,
					    &dts_chunkbench_proc_ops);
			}
		}
		ret = dts_server_start();
		if (ret)
			goto fail_server;
	}
	/* H26：cache selftest 作为 init 的最后一步——它之后不再有任何可失败
	 * 步骤，因此 init 错误级联永远不会在"selftest 撞挂死盘留下在飞 IO"
	 * 之后再走到 cache 拆除；级联仍统一走 dts_cache_abort_init() 的有界
	 * 拆除。 */
	ret = dts_cache_finalize_init();
	if (ret) {
		if (!dts_slot.managed)
			dts_server_stop();
		goto fail_server;
	}
	queue_delayed_work(system_unbound_wq, &dtfs_srv.zombie_work,
			   msecs_to_jiffies(5000));
	if (dts_slot.managed) {
		/* Registration is the last init step: the arbiter may call
		 * start() synchronously from inside it. */
		ret = dts_slot_attach_arbiter();
		if (ret) {
			cancel_delayed_work_sync(&dtfs_srv.zombie_work);
			goto fail_server;
		}
	}
	pr_info("dtfs_srv: loaded (port=%u addr=%s cap=%llu root_ino=%llu zombie_grace_ms=%u%s)\n",
		dts_param_port, dts_param_bind_addr ?: "127.0.0.1",
		dtfs_srv.cap_bytes, dtfs_srv.root_ino,
		dts_param_zombie_grace_ms,
		dts_slot.managed ? ", managed slot" : "");
	return 0;
fail_server:
	if (!dts_slot.managed) {
		if (dtfs_srv.proc_dir) {
			proc_remove(dtfs_srv.proc_dir);
			dtfs_srv.proc_dir = NULL;
		}
		dts_control_exit();
	}
fail_control:
	dts_export_exit();
fail_export:
	/* 与正常卸载顺序对齐（dtfs_srv_exit）：控制面之后先收 snap 注册表，
	 * 再 usage → tree。旧标签链此处误调 dts_tree_exit（与 fail_usage 重复，
	 * 仅靠 tree_ready 幂等门兜底），且漏掉 dts_snap_module_exit。 */
	dts_snap_module_exit();
fail_snap:
	dts_usage_exit();
fail_usage:
	dts_tree_exit();
fail_tree:
	dts_chunk_exit();
fail_chunk:
	/* H26：有界拆除（取消未开始的 work、绝不排空挂着死盘 IO 的队列）。 */
	dts_cache_abort_init();
fail_cache:
	dts_ns_exit();
	return ret;
}

/* A13 H3: tear the whole FS state down from inside a retired/aborted slot
 * (handover retire or abort_import).  The module exit below skips its own
 * teardown when this ran; every subsystem is released exactly once. */
void dts_slot_state_teardown(void)
{
	struct dts_zombie *z, *tmp;

	if (dts_slot.state_down)
		return;
	dts_slot.state_down = true;
	dts_control_dev_unregister();
	cancel_delayed_work_sync(&dtfs_srv.zombie_work);
	spin_lock(&dtfs_srv.zombie_lock);
	list_for_each_entry_safe(z, tmp, &dtfs_srv.zombies, node) {
		list_del(&z->node);
		kfree(z);
	}
	atomic64_set(&dtfs_srv.zombies_live, 0);
	spin_unlock(&dtfs_srv.zombie_lock);
	dts_export_exit();
	dts_snap_module_exit();
	dts_usage_exit();
	dts_tree_exit();
	dts_chunk_exit();
	dts_cache_exit();
	dts_ns_exit();
	pr_info("dtfs_srv: FS state torn down (handover retire/abort)\n");
}

static void __exit dtfs_srv_exit(void)
{
	struct dts_zombie *z, *tmp;

	if (dtfs_srv.proc_dir) {
		proc_remove(dtfs_srv.proc_dir);
		dtfs_srv.proc_dir = NULL;
	}
	dts_server_stop();
	cancel_delayed_work_sync(&dtfs_srv.zombie_work);
	spin_lock(&dtfs_srv.zombie_lock);
	list_for_each_entry_safe(z, tmp, &dtfs_srv.zombies, node) {
		list_del(&z->node);
		kfree(z);
	}
	atomic64_set(&dtfs_srv.zombies_live, 0);
	spin_unlock(&dtfs_srv.zombie_lock);
	if (!dts_slot.managed) {
		dts_control_exit();
	} else {
		/* Managed slot: genl/proc belong to the arbiter, but the export
		 * device may still be ours if this slot never parked. */
		dts_control_dev_unregister();
	}
	dts_slot_detach_arbiter();
	if (!dts_slot.state_down) {
		dts_export_exit();
		dts_snap_module_exit();
		dts_usage_exit();
		dts_tree_exit();
		dts_chunk_exit();
		dts_cache_exit();
		dts_ns_exit();
	}
	pr_info("dtfs_srv: unloaded\n");
}

module_init(dtfs_srv_init);
module_exit(dtfs_srv_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("DTFS kernel FS core and DTF1 data plane");
MODULE_VERSION("0.2.1-rc1");
