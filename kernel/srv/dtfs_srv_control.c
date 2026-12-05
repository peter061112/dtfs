// SPDX-License-Identifier: GPL-2.0-only
/*
 * DTFS kernel-side control channel — generic netlink family "dtfs_srv" and
 * the bounded /dev/dtfs_srv export device (M2/M5 skeleton).
 *
 * The Rust dtfs-server keeps the control plane; this family is how it drives
 * the in-kernel data plane: listener lifecycle (START/STOP), runtime
 * configuration (SET_CONFIG), introspection (GET_INFO/GET_STATS) and the
 * event stream (multicast group "events", no bulk data).  /dev/dtfs_srv is
 * the record-framed export device for bulk/blocking consumers: per-open
 * ioctl selects an export class and each read(2) returns one length-prefixed
 * record.  The M5 checkpoint class is reserved but answers -EOPNOTSUPP.
 *
 * Every command requires CAP_NET_ADMIN (GENL_ADMIN_PERM plus an explicit
 * capable() gate in each callback); the family version and every attribute
 * are validated strictly (unknown, out-of-range or inapplicable attributes
 * are rejected with -EINVAL by nlmsg_parse's NL_VALIDATE_STRICT).
 */
#include <linux/atomic.h>
#include <linux/capability.h>
#include <linux/fs.h>
#include <linux/inet.h>
#include <linux/kernel.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/sizes.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <net/genetlink.h>

#include "dtfs_srv.h"
#include "dtfs_srv_cache.h"
#include "dtfs_srv_chunk.h"
#include "dtfs_srv_control.h"
#include "dtfs_srv_export.h"
#include "dtfs_srv_state.h"
#include "dtfs_srv_tree.h"

/*
 * Core-side entry points: the parameterized listener and the stats snapshot.
 * proto.c currently only has the module-parameter driven dts_server_start()/
 * dts_server_stop(), so the contract below is declared here and backed by
 * __weak fallbacks to keep dtfs_srv.ko linkable.  A strong definition
 * elsewhere in the module (the eventual core-side implementation) overrides
 * the fallback at link time.  String arguments are only valid for the
 * duration of the call; the implementation must copy anything it keeps, and
 * must never log the token.
 */
extern int dts_start_listener(u32 port, const char *bind_addr,
			      const char *token, u64 max_bytes);
extern void dts_stop_listener(void);
extern void dts_stats_snapshot(struct dtfs_srv_stats *out);

__weak int dts_start_listener(u32 port, const char *bind_addr,
			      const char *token, u64 max_bytes)
{
	pr_info_ratelimited("dtfs_srv: START(port=%u) pending core-side parameterized listener\n",
			    port);
	return -EOPNOTSUPP;
}

__weak void dts_stop_listener(void)
{
	dts_server_stop();
}

__weak void dts_stats_snapshot(struct dtfs_srv_stats *out)
{
	memcpy(out, &dtfs_srv.stats, sizeof(*out));
}

/* "events" 在 genl_multicast_group 数组里的下标。 */
#define DTFS_SRV_MCGRP_IDX_EVENTS 0

/* SET_CONFIG 变更位（作为 CONFIG_CHANGED 事件的 value 上报）。 */
#define DTS_CFG_CHANGED_PRESSURE_WAIT_MS	(1U << 0)
#define DTS_CFG_CHANGED_CLAIM_POLICY		(1U << 1)

/* 单条 STATS 导出记录的 payload 大小，编译期保证 ≤ 导出上限。 */
static_assert(DTFS_SRV_STAT_COUNT * sizeof(struct dtfs_srv_stat_item) <=
	      DTFS_SRV_EXPORT_PAYLOAD_MAX);

struct dts_ctrl_state {
	struct mutex lock;
	bool genl_registered;
	bool dev_registered;
	/* 最近一次成功的 netlink START 的有效配置；关闭后回到模块参数。 */
	bool netlink_started;
	u32 started_port;
	char started_bind[INET_ADDRSTRLEN];
	bool started_auth_required;
	u64 started_max_bytes;
	u32 pressure_wait_ms;
	u32 claim_policy;
	atomic64_t event_seq;
};

static struct dts_ctrl_state dts_ctrl;

static struct genl_family dts_genl_family;	/* 定义在文件尾部 */

/* ---------------- stats snapshot ---------------- */

static const struct dts_stat_desc {
	const char *name;
	size_t offset;
} dts_stat_table[] = {
#define DTS_STAT_DESC(field) \
	{ .name = #field, .offset = offsetof(struct dtfs_srv_stats, field) }
	DTS_STAT_DESC(auth),
	DTS_STAT_DESC(auth_fail),
	DTS_STAT_DESC(lookup),
	DTS_STAT_DESC(getattr),
	DTS_STAT_DESC(readdir),
	DTS_STAT_DESC(create),
	DTS_STAT_DESC(open),
	DTS_STAT_DESC(close),
	DTS_STAT_DESC(read_ops),
	DTS_STAT_DESC(read_bytes),
	DTS_STAT_DESC(read_batches),
	DTS_STAT_DESC(write_ops),
	DTS_STAT_DESC(write_bytes),
	DTS_STAT_DESC(write_batches),
	DTS_STAT_DESC(setattr),
	DTS_STAT_DESC(unlink),
	DTS_STAT_DESC(rename),
	DTS_STAT_DESC(link),
	DTS_STAT_DESC(symlink),
	DTS_STAT_DESC(readlink),
	DTS_STAT_DESC(statfs),
	DTS_STAT_DESC(fsync_ops),
	DTS_STAT_DESC(heartbeat),
	DTS_STAT_DESC(endmount),
	DTS_STAT_DESC(claim),
	DTS_STAT_DESC(caps),
	DTS_STAT_DESC(unknown_op),
	DTS_STAT_DESC(bad_frame),
	DTS_STAT_DESC(op_errors),
	DTS_STAT_DESC(err_ebusy),
	DTS_STAT_DESC(err_ebadf),
	DTS_STAT_DESC(err_enoent),
	DTS_STAT_DESC(err_other),
	DTS_STAT_DESC(conn_drops),
	DTS_STAT_DESC(budget_waits),
	DTS_STAT_DESC(budget_timeouts),
	DTS_STAT_DESC(mem_peak),
	DTS_STAT_DESC(inodes_live),
	DTS_STAT_DESC(handles_live),
	DTS_STAT_DESC(mounts_live),
	DTS_STAT_DESC(conns_live),
	DTS_STAT_DESC(conns_total),
	DTS_STAT_DESC(chunk_bytes),
	DTS_STAT_DESC(chunk_count),
	DTS_STAT_DESC(zombies_live),
#undef DTS_STAT_DESC
};

/* The table backs IDs up to ZOMBIES_LIVE; the local-cache IDs below it
 * are served directly from the chunk/cache counters. */
static_assert(ARRAY_SIZE(dts_stat_table) == DTFS_SRV_STAT_ZOMBIES_LIVE);

static u64 dts_stat_read(const struct dtfs_srv_stats *snap, u32 id)
{
	struct dts_cache_stats cache;
	const atomic64_t *counter;

	switch (id) {
	case DTFS_SRV_STAT_MEM_PAYLOAD_BYTES:
		return dts_chunk_stat_mem_bytes();
	case DTFS_SRV_STAT_EVICTIONS:
		return dts_chunk_stat_evictions();
	case DTFS_SRV_STAT_EVICTED_BYTES:
		return dts_chunk_stat_evicted_bytes();
	case DTFS_SRV_STAT_WRITEBACKS:
		return dts_chunk_stat_writebacks();
	case DTFS_SRV_STAT_WRITEBACK_FAILURES:
		return dts_chunk_stat_writeback_failures();
	case DTFS_SRV_STAT_DISK_FULL_BYPASS:
		return dts_chunk_stat_disk_full_bypass();
	case DTFS_SRV_STAT_CHUNK_IO_ERRORS:
		return dts_chunk_stat_io_errors();
	case DTFS_SRV_STAT_RECLAIMS:
		return dts_chunk_stat_reclaims();
	case DTFS_SRV_STAT_GATE_BYPASS:
		return dts_chunk_stat_gate_bypass();
	case DTFS_SRV_STAT_PROMOTIONS:
		return dts_chunk_stat_promotions();
	case DTFS_SRV_STAT_TREE_BYTES_USED:
		return dts_tree_stat_budget_used();
	case DTFS_SRV_STAT_TREE_BYTES_CAP:
		return dts_tree_stat_budget_cap();
	case DTFS_SRV_STAT_CONN_BUF_CAP:
		return (u64)dtfs_srv.conn_limit * DTS_FRAME_MAX;
	case DTFS_SRV_STAT_CONN_BUF_USED:
		return (u64)atomic64_read(&snap->conns_live) * DTS_FRAME_MAX;
	case DTFS_SRV_STAT_TREE_GATE_REJECTS:
		return dts_tree_stat_gate_rejects();
	case DTFS_SRV_STAT_EXPORT_RECORDS:
		return (u64)atomic64_read(&snap->export_records);
	case DTFS_SRV_STAT_EXPORT_QUEUE_DROPS:
		return (u64)atomic64_read(&snap->export_queue_drops);
	case DTFS_SRV_STAT_EXPORT_BASELINE_REQUIRED:
		return (u64)atomic64_read(&snap->export_baseline_required);
	case DTFS_SRV_STAT_EXPORT_CURSOR_EXPIRED:
		return (u64)atomic64_read(&snap->export_cursor_expired);
	case DTFS_SRV_STAT_EXPORT_CONTENT_READS:
		return (u64)atomic64_read(&snap->export_content_reads);
	case DTFS_SRV_STAT_EXPORT_CONTENT_BYTES:
		return (u64)atomic64_read(&snap->export_content_bytes);
	case DTFS_SRV_STAT_EXPORT_CONTENT_MISSING:
		return (u64)atomic64_read(&snap->export_content_missing);
	case DTFS_SRV_STAT_EXPORT_DURABLE_ACKS:
		return (u64)atomic64_read(&snap->export_durable_acks);
	case DTFS_SRV_STAT_EXPORT_DURABLE_EVICTIONS:
		return (u64)atomic64_read(&snap->export_durable_evictions);
	default:
		break;
	}
	if (id >= DTFS_SRV_STAT_OP_ERRNO_0 && id <= DTFS_SRV_STAT_OP_ERRNO_19) {
		u32 slot = id - DTFS_SRV_STAT_OP_ERRNO_0;

		return (u64)atomic64_read(
			&dts_op_errno[slot / DTS_OP_ERRNO_CLASSES]
				     [slot % DTS_OP_ERRNO_CLASSES]);
	}
	dts_cache_stats(&cache);
	switch (id) {
	case DTFS_SRV_STAT_DISK_TIER_CAP_BYTES:
		return cache.capacity_bytes;
	case DTFS_SRV_STAT_DISK_TIER_USED_BYTES:
		return cache.used_bytes;
	case DTFS_SRV_STAT_DISK_TIER_FREE_BYTES:
		return cache.free_bytes;
	case DTFS_SRV_STAT_DISK_TIER_CHUNKS:
		return cache.chunks;
	case DTFS_SRV_STAT_DISK_TIER_READS:
		return cache.reads;
	case DTFS_SRV_STAT_DISK_TIER_WRITES:
		return cache.writes;
	case DTFS_SRV_STAT_DISK_TIER_READ_BYTES:
		return cache.read_bytes;
	case DTFS_SRV_STAT_DISK_TIER_WRITE_BYTES:
		return cache.write_bytes;
	case DTFS_SRV_STAT_DISK_TIER_ERRORS:
		return cache.errors;
	case DTFS_SRV_STAT_DISK_TIER_TIMEOUTS:
		return cache.timeouts;
	case DTFS_SRV_STAT_DISK_GATE_TRIPS:
		return cache.gate_trips;
	case DTFS_SRV_STAT_DISK_GATE_PROBE_OK:
		return cache.gate_probe_ok;
	case DTFS_SRV_STAT_DISK_GATE_PROBE_FAILURES:
		return cache.gate_probe_failures;
	case DTFS_SRV_STAT_INDEX_BYTES_USED:
		return cache.index_used_bytes;
	case DTFS_SRV_STAT_INDEX_BYTES_CAP:
		return cache.index_cap_bytes;
	default:
		break;
	}
	if (id > ARRAY_SIZE(dts_stat_table))
		return 0;
	counter = (const atomic64_t *)((const char *)snap +
				       dts_stat_table[id - 1].offset);
	return (u64)atomic64_read(counter);
}

/* ---------------- generic netlink plumbing ---------------- */

/*
 * 严格解析：版本不符、未知属性、越界属性、类型/长度不符一律 -EINVAL。
 * genl 核心自己的宽松解析之外，再按 NLP_VALIDATE_STRICT 复核一遍，
 * 保证「未知属性 -EINVAL」不依赖 family 的默认校验档位。
 */
static int dts_genl_parse(struct genl_info *info,
			  const struct nla_policy *policy,
			  struct nlattr **tb)
{
	if (info->genlhdr->version != DTFS_SRV_GENL_VERSION)
		return -EINVAL;
	memset(tb, 0, (DTFS_SRV_A_MAX + 1) * sizeof(tb[0]));
	return nlmsg_parse(info->nlhdr, GENL_HDRLEN, tb, DTFS_SRV_A_MAX,
			   policy, info->extack);
}

static struct sk_buff *dts_genl_reply_alloc(struct genl_info *info, u8 cmd,
					    void **hdr)
{
	struct sk_buff *skb;
	void *h;

	skb = genlmsg_new(NLMSG_GOODSIZE, GFP_KERNEL);
	if (!skb)
		return NULL;
	h = genlmsg_put(skb, info->snd_portid, info->snd_seq,
			&dts_genl_family, 0, cmd);
	if (!h) {
		nlmsg_free(skb);
		return NULL;
	}
	*hdr = h;
	return skb;
}

/* ---------------- attribute policies ---------------- */

/*
 * 6.8 的 nla_policy 内联 min/max 是 s16，超过 32767 的边界必须用
 * NLA_POLICY_FULL_RANGE 指到 netlink_range_validation（u64）。
 */
static const struct netlink_range_validation dts_range_port = {
	.min = 1,
	.max = 65535,
};

static const struct netlink_range_validation dts_range_pressure_wait = {
	.min = 0,
	.max = DTFS_SRV_PRESSURE_WAIT_MS_MAX,
};

/* 不接受任何属性的命令：全部 NLA_REJECT，出现即 -EINVAL。 */
static const struct nla_policy dts_policy_none[DTFS_SRV_A_MAX + 1] = {
	[DTFS_SRV_A_PORT] = { .type = NLA_REJECT },
	[DTFS_SRV_A_BIND_ADDR] = { .type = NLA_REJECT },
	[DTFS_SRV_A_AUTH_TOKEN] = { .type = NLA_REJECT },
	[DTFS_SRV_A_MAX_BYTES] = { .type = NLA_REJECT },
	[DTFS_SRV_A_PRESSURE_WAIT_MS] = { .type = NLA_REJECT },
	[DTFS_SRV_A_CLAIM_POLICY] = { .type = NLA_REJECT },
};

static const struct nla_policy dts_policy_start[DTFS_SRV_A_MAX + 1] = {
	[DTFS_SRV_A_PORT] = NLA_POLICY_FULL_RANGE(NLA_U32, &dts_range_port),
	[DTFS_SRV_A_BIND_ADDR] = { .type = NLA_STRING,
				   .len = INET_ADDRSTRLEN },
	[DTFS_SRV_A_AUTH_TOKEN] = { .type = NLA_STRING,
				    .len = DTFS_SRV_TOKEN_MAX },
	[DTFS_SRV_A_MAX_BYTES] = { .type = NLA_U64 },
	[DTFS_SRV_A_PRESSURE_WAIT_MS] = { .type = NLA_REJECT },
	[DTFS_SRV_A_CLAIM_POLICY] = { .type = NLA_REJECT },
};

static const struct nla_policy dts_policy_set_config[DTFS_SRV_A_MAX + 1] = {
	[DTFS_SRV_A_PORT] = { .type = NLA_REJECT },
	[DTFS_SRV_A_BIND_ADDR] = { .type = NLA_REJECT },
	[DTFS_SRV_A_AUTH_TOKEN] = { .type = NLA_REJECT },
	[DTFS_SRV_A_MAX_BYTES] = { .type = NLA_REJECT },
	[DTFS_SRV_A_PRESSURE_WAIT_MS] =
		NLA_POLICY_FULL_RANGE(NLA_U32, &dts_range_pressure_wait),
	[DTFS_SRV_A_CLAIM_POLICY] =
		NLA_POLICY_MASK(NLA_U32, DTFS_SRV_CLAIM_POLICY_MASK),
};

/* ---------------- generic netlink handlers ---------------- */

static int dts_genl_get_info(struct sk_buff *skb, struct genl_info *info)
{
	struct nlattr *tb[DTFS_SRV_A_MAX + 1];
	const char *bind_addr;
	struct sk_buff *rsp;
	bool running;
	bool auth_required;
	u32 port;
	u32 caps;
	void *hdr;
	int ret;

	if (!capable(CAP_NET_ADMIN))
		return -EPERM;
	ret = dts_genl_parse(info, dts_policy_none, tb);
	if (ret)
		return ret;

	caps = DTFS_SRV_CAP_GENL_CONTROL | DTFS_SRV_CAP_DEV_EXPORT |
	       DTFS_SRV_CAP_EVENTS;
	if (dts_cache_enabled())
		caps |= DTFS_SRV_CAP_LOCAL_CACHE;
	/* M5 K1: the checkpoint/content export is only advertised when the
	 * chunk store uses SHA-256 identities (fail closed otherwise). */
	if (dts_export_capable())
		caps |= DTFS_SRV_CAP_CHECKPOINT;

	rsp = dts_genl_reply_alloc(info, DTFS_SRV_CMD_GET_INFO, &hdr);
	if (!rsp)
		return -ENOMEM;

	mutex_lock(&dts_ctrl.lock);
	running = dtfs_srv.listener != NULL;
	port = dts_ctrl.netlink_started ? dts_ctrl.started_port :
					  dts_param_port;
	bind_addr = dts_ctrl.netlink_started ? dts_ctrl.started_bind :
		     (dts_param_bind_addr ?: "127.0.0.1");
	auth_required = dts_ctrl.netlink_started ? dts_ctrl.started_auth_required :
			 (dts_param_auth_token && dts_param_auth_token[0]);
	ret = nla_put_u32(rsp, DTFS_SRV_INFO_FAMILY_VERSION,
			  DTFS_SRV_GENL_VERSION);
	ret = ret ?: nla_put_u32(rsp, DTFS_SRV_INFO_ABI_VERSION, DTFS_VERSION);
	ret = ret ?: nla_put_string(rsp, DTFS_SRV_INFO_CONTROL_VERSION,
				    DTFS_SRV_CONTROL_VERSION);
	ret = ret ?: nla_put_u32(rsp, DTFS_SRV_INFO_CAPABILITIES, caps);
	ret = ret ?: nla_put_u32(rsp, DTFS_SRV_INFO_FAMILY_ID,
				 (u32)dts_genl_family.id);
	ret = ret ?: nla_put_u32(rsp, DTFS_SRV_INFO_EVENTS_MCGRP_ID,
				 dts_genl_family.mcgrp_offset +
				 DTFS_SRV_MCGRP_IDX_EVENTS);
	ret = ret ?: nla_put_u8(rsp, DTFS_SRV_INFO_LISTENER_RUNNING,
				running ? 1 : 0);
	ret = ret ?: nla_put_u32(rsp, DTFS_SRV_INFO_LISTENER_PORT,
				 running ? port : 0);
	ret = ret ?: nla_put_string(rsp, DTFS_SRV_INFO_LISTENER_BIND_ADDR,
				    bind_addr);
	ret = ret ?: nla_put_u64_64bit(rsp, DTFS_SRV_INFO_MEM_CAP,
				       dtfs_srv.cap_bytes, DTFS_SRV_INFO_PAD);
	ret = ret ?: nla_put_u64_64bit(rsp, DTFS_SRV_INFO_MEM_USED,
				       (u64)atomic64_read(&dtfs_srv.used_bytes),
				       DTFS_SRV_INFO_PAD);
	ret = ret ?: nla_put_u32(rsp, DTFS_SRV_INFO_MAX_CONNS,
				 dtfs_srv.conn_limit);
	ret = ret ?: nla_put_u32(rsp, DTFS_SRV_INFO_PRESSURE_WAIT_MS,
				 dts_ctrl.pressure_wait_ms);
	ret = ret ?: nla_put_u32(rsp, DTFS_SRV_INFO_CLAIM_POLICY,
				 dts_ctrl.claim_policy);
	ret = ret ?: nla_put_u8(rsp, DTFS_SRV_INFO_AUTH_REQUIRED,
				auth_required ? 1 : 0);
	mutex_unlock(&dts_ctrl.lock);
	if (ret) {
		nlmsg_free(rsp);
		return -EMSGSIZE;
	}

	genlmsg_end(rsp, hdr);
	return genlmsg_reply(rsp, info);
}

static int dts_genl_start(struct sk_buff *skb, struct genl_info *info)
{
	struct nlattr *tb[DTFS_SRV_A_MAX + 1];
	char bind_buf[INET_ADDRSTRLEN];
	char token_buf[DTFS_SRV_TOKEN_MAX];
	const char *bind_addr;
	const char *token;
	u8 parsed[4];
	u32 port;
	u64 max_bytes;
	int ret;

	if (!capable(CAP_NET_ADMIN))
		return -EPERM;
	ret = dts_genl_parse(info, dts_policy_start, tb);
	if (ret)
		return ret;

	/* 合并语义：属性优先，缺省回落到模块参数。 */
	port = dts_param_port;
	if (tb[DTFS_SRV_A_PORT])
		port = nla_get_u32(tb[DTFS_SRV_A_PORT]);
	if (!port || port > 65535)
		return -EINVAL;

	bind_addr = dts_param_bind_addr ?: "127.0.0.1";
	if (tb[DTFS_SRV_A_BIND_ADDR]) {
		if (nla_strscpy(bind_buf, tb[DTFS_SRV_A_BIND_ADDR],
				sizeof(bind_buf)) < 0)
			return -EINVAL;
		bind_addr = bind_buf;
	}
	if (in4_pton(bind_addr, -1, parsed, -1, NULL) != 1)
		return -EINVAL;

	token = dts_param_auth_token;
	if (tb[DTFS_SRV_A_AUTH_TOKEN]) {
		if (nla_strscpy(token_buf, tb[DTFS_SRV_A_AUTH_TOKEN],
				sizeof(token_buf)) < 0)
			return -EINVAL;
		token = token_buf;
	}

	/*
	 * 合并语义：属性优先，缺省回落到模块参数。max_bytes 模块参数在
	 * core.c 里是 static 且不可读，缺省取等效的当前预算上限 cap_bytes
	 * （加载期由该参数确定）。
	 */
	max_bytes = dtfs_srv.cap_bytes;
	if (tb[DTFS_SRV_A_MAX_BYTES]) {
		max_bytes = nla_get_u64(tb[DTFS_SRV_A_MAX_BYTES]);
		if (max_bytes < DTFS_SRV_MAX_BYTES_MIN ||
		    max_bytes > DTFS_SRV_MAX_BYTES_MAX)
			return -EINVAL;
	}

	mutex_lock(&dts_ctrl.lock);
	if (dtfs_srv.listener) {
		ret = -EALREADY;
		goto out_unlock;
	}
	ret = dts_start_listener(port, bind_addr, token, max_bytes);
	if (ret)
		goto out_unlock;
	dts_ctrl.netlink_started = true;
	dts_ctrl.started_port = port;
	strscpy(dts_ctrl.started_bind, bind_addr, sizeof(dts_ctrl.started_bind));
	dts_ctrl.started_auth_required = token && token[0];
	dts_ctrl.started_max_bytes = max_bytes;
	mutex_unlock(&dts_ctrl.lock);

	dts_control_notify(DTFS_SRV_EVENT_LISTENER_UP, port);
	return 0;

out_unlock:
	mutex_unlock(&dts_ctrl.lock);
	return ret;
}

static int dts_genl_stop(struct sk_buff *skb, struct genl_info *info)
{
	struct nlattr *tb[DTFS_SRV_A_MAX + 1];
	bool was_running;
	int ret;

	if (!capable(CAP_NET_ADMIN))
		return -EPERM;
	ret = dts_genl_parse(info, dts_policy_none, tb);
	if (ret)
		return ret;

	mutex_lock(&dts_ctrl.lock);
	was_running = dtfs_srv.listener != NULL;
	if (was_running)
		dts_stop_listener();
	dts_ctrl.netlink_started = false;
	mutex_unlock(&dts_ctrl.lock);

	if (was_running)
		dts_control_notify(DTFS_SRV_EVENT_LISTENER_DOWN, 0);
	return 0;
}

static int dts_genl_set_config(struct sk_buff *skb, struct genl_info *info)
{
	struct nlattr *tb[DTFS_SRV_A_MAX + 1];
	u32 wait_ms;
	u32 claim;
	u64 changed = 0;
	int ret;

	if (!capable(CAP_NET_ADMIN))
		return -EPERM;
	ret = dts_genl_parse(info, dts_policy_set_config, tb);
	if (ret)
		return ret;

	mutex_lock(&dts_ctrl.lock);
	if (tb[DTFS_SRV_A_PRESSURE_WAIT_MS]) {
		wait_ms = nla_get_u32(tb[DTFS_SRV_A_PRESSURE_WAIT_MS]);
		if (dts_ctrl.pressure_wait_ms != wait_ms) {
			dts_ctrl.pressure_wait_ms = wait_ms;
			changed |= DTS_CFG_CHANGED_PRESSURE_WAIT_MS;
		}
	}
	if (tb[DTFS_SRV_A_CLAIM_POLICY]) {
		claim = nla_get_u32(tb[DTFS_SRV_A_CLAIM_POLICY]);
		if (claim & ~DTFS_SRV_CLAIM_POLICY_MASK) {
			mutex_unlock(&dts_ctrl.lock);
			return -EINVAL;
		}
		if (dts_ctrl.claim_policy != claim) {
			dts_ctrl.claim_policy = claim;
			changed |= DTS_CFG_CHANGED_CLAIM_POLICY;
		}
	}
	mutex_unlock(&dts_ctrl.lock);

	if (changed)
		dts_control_notify(DTFS_SRV_EVENT_CONFIG_CHANGED, changed);
	return 0;
}

static int dts_genl_get_stats(struct sk_buff *skb, struct genl_info *info)
{
	struct nlattr *tb[DTFS_SRV_A_MAX + 1];
	struct dtfs_srv_stats *snap;
	struct sk_buff *rsp;
	struct nlattr *nest;
	u32 i;
	void *hdr;
	int ret;

	if (!capable(CAP_NET_ADMIN))
		return -EPERM;
	ret = dts_genl_parse(info, dts_policy_none, tb);
	if (ret)
		return ret;

	/* The snapshot struct is too large for the kernel stack. */
	snap = kmalloc(sizeof(*snap), GFP_KERNEL);
	if (!snap)
		return -ENOMEM;
	dts_stats_snapshot(snap);

	rsp = dts_genl_reply_alloc(info, DTFS_SRV_CMD_GET_STATS, &hdr);
	if (!rsp) {
		kfree(snap);
		return -ENOMEM;
	}
	nest = nla_nest_start_noflag(rsp, DTFS_SRV_STATS_COUNTERS);
	if (!nest)
		goto out_free;
	for (i = 0; i < DTFS_SRV_STAT_COUNT; i++) {
		if (nla_put_u64_64bit(rsp, i + 1, dts_stat_read(snap, i + 1),
				      DTFS_SRV_STATS_PAD))
			goto out_cancel;
	}
	nla_nest_end(rsp, nest);
	genlmsg_end(rsp, hdr);
	kfree(snap);
	return genlmsg_reply(rsp, info);

out_cancel:
	nla_nest_cancel(rsp, nest);
out_free:
	nlmsg_free(rsp);
	kfree(snap);
	return -EMSGSIZE;
}

static int dts_genl_events(struct sk_buff *skb, struct genl_info *info)
{
	struct nlattr *tb[DTFS_SRV_A_MAX + 1];
	struct sk_buff *rsp;
	void *hdr;
	int ret;

	if (!capable(CAP_NET_ADMIN))
		return -EPERM;
	ret = dts_genl_parse(info, dts_policy_none, tb);
	if (ret)
		return ret;

	rsp = dts_genl_reply_alloc(info, DTFS_SRV_CMD_EVENTS, &hdr);
	if (!rsp)
		return -ENOMEM;
	ret = nla_put_string(rsp, DTFS_SRV_EV_MCAST_GROUP,
			     DTFS_SRV_MCGRP_EVENTS);
	ret = ret ?: nla_put_u32(rsp, DTFS_SRV_EV_MASK, DTFS_SRV_EVENT_MASK);
	ret = ret ?: nla_put_u64_64bit(rsp, DTFS_SRV_EV_SEQ,
				       (u64)atomic64_read(&dts_ctrl.event_seq),
				       DTFS_SRV_EV_PAD);
	if (ret) {
		nlmsg_free(rsp);
		return -EMSGSIZE;
	}
	genlmsg_end(rsp, hdr);
	return genlmsg_reply(rsp, info);
}

/* ---------------- event channel ---------------- */

int dts_control_notify(u32 event, u64 value)
{
	struct sk_buff *skb;
	void *hdr;
	int ret;

	if (!READ_ONCE(dts_ctrl.genl_registered))
		return -ENODEV;
	skb = genlmsg_new(NLMSG_GOODSIZE, GFP_KERNEL);
	if (!skb)
		return -ENOMEM;
	hdr = genlmsg_put(skb, 0, 0, &dts_genl_family, 0, DTFS_SRV_CMD_EVENTS);
	if (!hdr) {
		nlmsg_free(skb);
		return -EMSGSIZE;
	}
	atomic64_inc(&dts_ctrl.event_seq);
	ret = nla_put_u32(skb, DTFS_SRV_EV_EVENT, event);
	ret = ret ?: nla_put_u64_64bit(skb, DTFS_SRV_EV_VALUE, value,
				       DTFS_SRV_EV_PAD);
	if (ret) {
		nlmsg_free(skb);
		return -EMSGSIZE;
	}
	genlmsg_end(skb, hdr);
	/* 广播路径拥有 skb；-ESRCH 只表示当前没有订阅者。 */
	ret = genlmsg_multicast(&dts_genl_family, skb, 0,
				DTFS_SRV_MCGRP_IDX_EVENTS, GFP_KERNEL);
	return ret == -ESRCH ? 0 : ret;
}

/* ---------------- generic netlink family ---------------- */

static const struct genl_ops dts_genl_ops[] = {
	{
		.cmd = DTFS_SRV_CMD_GET_INFO,
		.doit = dts_genl_get_info,
		.flags = GENL_ADMIN_PERM,
		.policy = dts_policy_none,
		.maxattr = DTFS_SRV_A_MAX,
	},
	{
		.cmd = DTFS_SRV_CMD_START,
		.doit = dts_genl_start,
		.flags = GENL_ADMIN_PERM,
		.policy = dts_policy_start,
		.maxattr = DTFS_SRV_A_MAX,
	},
	{
		.cmd = DTFS_SRV_CMD_STOP,
		.doit = dts_genl_stop,
		.flags = GENL_ADMIN_PERM,
		.policy = dts_policy_none,
		.maxattr = DTFS_SRV_A_MAX,
	},
	{
		.cmd = DTFS_SRV_CMD_SET_CONFIG,
		.doit = dts_genl_set_config,
		.flags = GENL_ADMIN_PERM,
		.policy = dts_policy_set_config,
		.maxattr = DTFS_SRV_A_MAX,
	},
	{
		.cmd = DTFS_SRV_CMD_GET_STATS,
		.doit = dts_genl_get_stats,
		.flags = GENL_ADMIN_PERM,
		.policy = dts_policy_none,
		.maxattr = DTFS_SRV_A_MAX,
	},
	{
		.cmd = DTFS_SRV_CMD_EVENTS,
		.doit = dts_genl_events,
		.flags = GENL_ADMIN_PERM,
		.policy = dts_policy_none,
		.maxattr = DTFS_SRV_A_MAX,
	},
};

static const struct genl_multicast_group dts_genl_mcgrps[] = {
	{ .name = DTFS_SRV_MCGRP_EVENTS },
};

static struct genl_family dts_genl_family = {
	.name = DTFS_SRV_GENL_NAME,
	.version = DTFS_SRV_GENL_VERSION,
	.maxattr = DTFS_SRV_A_MAX,
	.module = THIS_MODULE,
	.ops = dts_genl_ops,
	.n_ops = ARRAY_SIZE(dts_genl_ops),
	.mcgrps = dts_genl_mcgrps,
	.n_mcgrps = ARRAY_SIZE(dts_genl_mcgrps),
};

/* ---------------- /dev/dtfs_srv export device ---------------- */

struct dts_export_file {
	struct mutex lock;
	u8 *buf;
	size_t buf_cap;
	u32 export_class;
	u64 seq;
	/* M5 K1: per-open export reader (checkpoint stream + content staging).
	 * NULL when the export module is unavailable (STATS/EVENTS still work). */
	struct dts_export_reader *reader;
	bool checkpoint_started;
};

/* STATS 类别的一次 read 返回整条消息（头 + 全部计数器项）。 */
struct dts_export_stats_msg {
	struct dtfs_srv_export_rec rec;
	struct dtfs_srv_stat_item items[DTFS_SRV_STAT_COUNT];
};

static int dts_export_open(struct inode *inode, struct file *file)
{
	struct dts_export_file *state;

	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;
	state = kzalloc(sizeof(*state), GFP_KERNEL);
	if (!state)
		return -ENOMEM;
	mutex_init(&state->lock);
	state->reader = dts_export_reader_open();
	if (IS_ERR(state->reader)) {
		int ret = PTR_ERR(state->reader);

		state->reader = NULL;
		if (ret != -ENODEV) {
			kfree(state);
			return ret;
		}
	}
	file->private_data = state;
	return 0;
}

static int dts_export_release(struct inode *inode, struct file *file)
{
	struct dts_export_file *state = file->private_data;

	if (state) {
		dts_export_reader_close(state->reader);
		kvfree(state->buf);
		kfree(state);
	}
	file->private_data = NULL;
	return 0;
}

/* Read one KEP record (CHECKPOINT) or one staged chunk's bytes (CONTENT)
 * into the caller's buffer after the 16-byte export frame header.
 * Caller holds state->lock. */
static ssize_t dts_export_read_record_locked(struct dts_export_file *state,
					     char __user *ubuf, size_t count,
					     bool content)
{
	struct dtfs_srv_export_rec rec;
	size_t alloc_len;
	u8 *buf;
	u32 got = 0;
	size_t total;
	int ret;

	if (count < sizeof(rec) + 1)
		return -EMSGSIZE;
	alloc_len = min_t(size_t, count, SZ_16M);
	if (alloc_len > state->buf_cap) {
		u8 *nbuf = kvmalloc(alloc_len, GFP_KERNEL);

		if (!nbuf)
			return -ENOMEM;
		kvfree(state->buf);
		state->buf = nbuf;
		state->buf_cap = alloc_len;
	}
	buf = state->buf;
	if (content)
		ret = dts_export_content_next(state->reader,
					      buf + sizeof(rec),
					      (u32)(alloc_len - sizeof(rec)),
					      &got);
	else
		ret = dts_export_next(state->reader, buf + sizeof(rec),
				      (u32)(alloc_len - sizeof(rec)), &got);
	if (ret <= 0)
		return ret ? ret : -EAGAIN;	/* idle right now */
	rec.len = got;
	rec.class = state->export_class;
	rec.seq = state->seq++;
	memcpy(buf, &rec, sizeof(rec));
	total = sizeof(rec) + got;
	return copy_to_user(ubuf, buf, total) ? -EFAULT : (ssize_t)total;
}

static ssize_t dts_export_read(struct file *file, char __user *ubuf,
			       size_t count, loff_t *ppos)
{
	struct dts_export_file *state = file->private_data;
	struct dtfs_srv_stats *snap;
	struct dts_export_stats_msg *msg;
	size_t payload_len;
	size_t total;
	u32 i;
	ssize_t ret = 0;

	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;

	mutex_lock(&state->lock);
	switch (state->export_class) {
	case DTFS_SRV_EXPORT_STATS:
		payload_len = sizeof(msg->items);
		break;
	case DTFS_SRV_EXPORT_EVENTS:
		mutex_unlock(&state->lock);
		return -EAGAIN;		/* 骨架：当前没有排队中的事件 */
	case DTFS_SRV_EXPORT_CHECKPOINT:
		if (!state->reader || !state->checkpoint_started)
			ret = -EOPNOTSUPP;
		else
			ret = dts_export_read_record_locked(state, ubuf, count,
							    false);
		mutex_unlock(&state->lock);
		return ret;
	case DTFS_SRV_EXPORT_CONTENT:
		if (!state->reader)
			ret = -EOPNOTSUPP;
		else
			ret = dts_export_read_record_locked(state, ubuf, count,
							    true);
		mutex_unlock(&state->lock);
		return ret;
	case DTFS_SRV_EXPORT_STATE: {
		/* Read-only exporter view (A13): same 16-byte frame header,
		 * one fixed payload.  No checkpoint claim required. */
		struct dtfs_srv_export_rec rec;
		struct dtfs_srv_export_state_view view;

		total = sizeof(rec) + sizeof(view);
		if (count < total) {
			mutex_unlock(&state->lock);
			return -EMSGSIZE;
		}
		memset(&view, 0, sizeof(view));
		dts_export_state_view(&view);
		memset(&rec, 0, sizeof(rec));
		rec.len = sizeof(view);
		rec.class = state->export_class;
		rec.seq = state->seq++;
		if (copy_to_user(ubuf, &rec, sizeof(rec)) ||
		    copy_to_user(ubuf + sizeof(rec), &view, sizeof(view))) {
			mutex_unlock(&state->lock);
			return -EFAULT;
		}
		mutex_unlock(&state->lock);
		return total;
	}
	default:
		mutex_unlock(&state->lock);
		return -EINVAL;		/* 未选择导出类别 */
	}

	if (count < sizeof(msg->rec)) {
		mutex_unlock(&state->lock);
		return -EINVAL;
	}
	if (count - sizeof(msg->rec) < payload_len) {
		mutex_unlock(&state->lock);
		return -EMSGSIZE;
	}

	msg = kmalloc(sizeof(*msg), GFP_KERNEL);
	snap = kmalloc(sizeof(*snap), GFP_KERNEL);
	if (!msg || !snap) {
		mutex_unlock(&state->lock);
		kfree(msg);
		kfree(snap);
		return -ENOMEM;
	}
	dts_stats_snapshot(snap);
	for (i = 0; i < DTFS_SRV_STAT_COUNT; i++) {
		msg->items[i].id = i + 1;
		msg->items[i].reserved = 0;
		msg->items[i].value = dts_stat_read(snap, i + 1);
	}
	total = sizeof(msg->rec) + payload_len;
	msg->rec.len = payload_len;
	msg->rec.class = state->export_class;
	msg->rec.seq = state->seq++;
	if (copy_to_user(ubuf, msg, total))
		ret = -EFAULT;
	mutex_unlock(&state->lock);
	kfree(msg);
	kfree(snap);
	return ret ? ret : total;
}

static long dts_export_ioctl(struct file *file, unsigned int cmd,
			     unsigned long arg)
{
	struct dts_export_file *state = file->private_data;
	u32 export_class;

	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;

	switch (cmd) {
	case DTFS_SRV_IOC_SET_EXPORT_CLASS:
		if (copy_from_user(&export_class, (u32 __user *)arg,
				   sizeof(export_class)))
			return -EFAULT;
		if (export_class >= (u32)__DTFS_SRV_EXPORT_MAX)
			return -EINVAL;
		mutex_lock(&state->lock);
		state->export_class = export_class;
		state->seq = 0;
		mutex_unlock(&state->lock);
		return 0;
	case DTFS_SRV_IOC_GET_EXPORT_CLASS:
		mutex_lock(&state->lock);
		export_class = state->export_class;
		mutex_unlock(&state->lock);
		if (copy_to_user((u32 __user *)arg, &export_class,
				 sizeof(export_class)))
			return -EFAULT;
		return 0;
	case DTFS_SRV_IOC_CHECKPOINT: {
		struct dtfs_srv_checkpoint_req req;
		int ret;

		if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
			return -EFAULT;
		if (req.reserved)
			return -EINVAL;
		mutex_lock(&state->lock);
		if (!state->reader) {
			mutex_unlock(&state->lock);
			return -EOPNOTSUPP;
		}
		ret = dts_export_checkpoint(state->reader, req.generation,
					    req.flags);
		if (!ret) {
			state->export_class = DTFS_SRV_EXPORT_CHECKPOINT;
			state->checkpoint_started = true;
			state->seq = 0;
		}
		mutex_unlock(&state->lock);
		return ret;
	}
	case DTFS_SRV_IOC_EXPORT_ACK: {
		struct dtfs_srv_export_ack ack;
		int ret;

		if (copy_from_user(&ack, (void __user *)arg, sizeof(ack)))
			return -EFAULT;
		mutex_lock(&state->lock);
		if (!state->reader) {
			mutex_unlock(&state->lock);
			return -EOPNOTSUPP;
		}
		ret = dts_export_ack(state->reader, ack.seq);
		mutex_unlock(&state->lock);
		return ret;
	}
	case DTFS_SRV_IOC_CHUNK_READ: {
		struct dtfs_srv_chunk_req req;
		int ret;

		if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
			return -EFAULT;
		if (req.flags)
			return -EINVAL;
		mutex_lock(&state->lock);
		if (!state->reader) {
			mutex_unlock(&state->lock);
			return -EOPNOTSUPP;
		}
		ret = dts_export_chunk_read(state->reader, req.cid, req.digest,
					    req.offset, req.len);
		if (!ret) {
			state->export_class = DTFS_SRV_EXPORT_CONTENT;
			state->seq = 0;
		}
		mutex_unlock(&state->lock);
		return ret;
	}
	case DTFS_SRV_IOC_CHUNK_ACK: {
		struct dtfs_srv_chunk_ack ack;

		if (copy_from_user(&ack, (void __user *)arg, sizeof(ack)))
			return -EFAULT;
		if (ack.reserved)
			return -EINVAL;
		return dts_export_chunk_ack(ack.digest, ack.status);
	}
	case DTFS_SRV_IOC_STATE_EXPORT: {
		struct dtfs_srv_state_xchg req;
		void *buf = NULL;
		u32 blen = 0;
		int ret;

		if (!dts_test_hooks())
			return -EOPNOTSUPP;
		if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
			return -EFAULT;
		ret = dts_state_export_to_buf(&buf, &blen, 0);
		if (ret)
			return ret;
		req.out_len = blen;
		if (blen > req.len) {
			int cerr = copy_to_user((void __user *)arg, &req,
						sizeof(req)) ? -EFAULT : -EMSGSIZE;

			kvfree(buf);
			return cerr;
		}
		if (copy_to_user((void __user *)req.buf, buf, blen)) {
			kvfree(buf);
			return -EFAULT;
		}
		kvfree(buf);
		if (copy_to_user((void __user *)arg, &req, sizeof(req)))
			return -EFAULT;
		return 0;
	}
	case DTFS_SRV_IOC_STATE_IMPORT: {
		struct dtfs_srv_state_xchg req;
		void *buf;
		int ret;

		if (!dts_test_hooks())
			return -EOPNOTSUPP;
		if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
			return -EFAULT;
		if (!req.len || req.len > (64U * 1024U * 1024U))
			return -EINVAL;
		buf = vmalloc(req.len);
		if (!buf)
			return -ENOMEM;
		if (copy_from_user(buf, (void __user *)req.buf, req.len)) {
			vfree(buf);
			return -EFAULT;
		}
		ret = dts_state_import(buf, req.len);
		vfree(buf);
		return ret;
	}
	default:
		return -ENOTTY;
	}
}

static const struct file_operations dts_export_fops = {
	.owner		= THIS_MODULE,
	.open		= dts_export_open,
	.release	= dts_export_release,
	.read		= dts_export_read,
	.unlocked_ioctl	= dts_export_ioctl,
	.compat_ioctl	= dts_export_ioctl,
	.llseek		= no_llseek,
};

static struct miscdevice dts_export_misc = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = DTFS_SRV_DEVICE_NAME,
	.fops = &dts_export_fops,
	.mode = 0600,
};

/* ---------------- lifecycle ---------------- */

/* A13: the export device follows the serving slot, so its registration is
 * separable from the genl/proc control plane (a managed slot registers only
 * the device; the arbiter owns everything else).  Idempotent; sleeps. */
int dts_control_dev_register(void)
{
	int ret;

	/* Frozen userspace-visible exporter view (export class STATE):
	 * pin the size and the 8-byte field alignment userspace parses. */
	BUILD_BUG_ON(sizeof(struct dtfs_srv_export_state_view) != 72);
	BUILD_BUG_ON(offsetof(struct dtfs_srv_export_state_view, baseline_required) != 56);
	BUILD_BUG_ON(offsetof(struct dtfs_srv_export_state_view, layout_epoch) != 64);
	if (dts_ctrl.dev_registered)
		return 0;
	ret = misc_register(&dts_export_misc);
	if (ret)
		return ret;
	dts_ctrl.dev_registered = true;
	return 0;
}

void dts_control_dev_unregister(void)
{
	if (!dts_ctrl.dev_registered)
		return;
	misc_deregister(&dts_export_misc);
	dts_ctrl.dev_registered = false;
}

int dts_control_init(void)
{
	int ret;

	dtfs_srv_abi_build_asserts();
	mutex_init(&dts_ctrl.lock);
	atomic64_set(&dts_ctrl.event_seq, 0);
	dts_ctrl.pressure_wait_ms = DTFS_SRV_PRESSURE_WAIT_MS_DEFAULT;
	dts_ctrl.claim_policy = DTFS_SRV_CLAIM_POLICY_DEFAULT;

	ret = genl_register_family(&dts_genl_family);
	if (ret)
		return ret;
	dts_ctrl.genl_registered = true;

	ret = dts_control_dev_register();
	if (ret) {
		dts_ctrl.genl_registered = false;
		genl_unregister_family(&dts_genl_family);
		return ret;
	}

	pr_info("dtfs_srv: control channel up (genl \"%s\" v%u id=%d, mcgrp \"%s\" id=%u, /dev/%s)\n",
		DTFS_SRV_GENL_NAME, DTFS_SRV_GENL_VERSION, dts_genl_family.id,
		DTFS_SRV_MCGRP_EVENTS,
		dts_genl_family.mcgrp_offset + DTFS_SRV_MCGRP_IDX_EVENTS,
		DTFS_SRV_DEVICE_NAME);
	return 0;
}

void dts_control_exit(void)
{
	dts_control_dev_unregister();
	if (dts_ctrl.genl_registered) {
		dts_ctrl.genl_registered = false;
		genl_unregister_family(&dts_genl_family);
	}
}
