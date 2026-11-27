/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * DTFS kernel-side control channel: generic netlink family "dtfs_srv" 与
 * /dev/dtfs_srv 有界导出设备（M2/M5 骨架）。
 *
 * 控制面契约（设计 server-kernel-datapath.md §3.3）：
 *   - generic netlink family "dtfs_srv" version 1，全部命令要求
 *     CAP_NET_ADMIN；family 版本不符或出现未知/越界属性一律 -EINVAL。
 *   - 命令：GET_INFO / START / STOP / SET_CONFIG / GET_STATS / EVENTS。
 *     事件经 multicast group "events" 下发，属性见 dtfs_srv_event_attr。
 *   - START 的属性与模块参数合并：未给出的属性沿用 port/bind_addr/
 *     auth_token/max_bytes 模块参数（max_bytes 缺省为当前预算上限
 *     cap_bytes）；START 不重启已在运行的监听器（-EALREADY），STOP 幂等。
 *   - auth_token 永不回传、永不落日志；GET_INFO 只报告 AUTH_REQUIRED。
 *   - /dev/dtfs_srv 是 0600 root-only 导出设备：ioctl 选择导出类别，
 *     read 每次返回一条长度前缀记录；M5 checkpoint 相关操作占位，
 *     返回 -EOPNOTSUPP。
 *
 * 本文件的常量是与用户态 dtfs-server 的 ABI：修改任何编号都必须
 * 递增 DTFS_SRV_GENL_VERSION 并同步 Rust 侧镜像。
 */
#ifndef DTFS_SRV_CONTROL_H
#define DTFS_SRV_CONTROL_H

#include <linux/types.h>
#include <linux/ioctl.h>

#include "dtfs_srv_abi.h"

#define DTFS_SRV_GENL_NAME		"dtfs_srv"
#define DTFS_SRV_GENL_VERSION		1U
#define DTFS_SRV_CONTROL_VERSION	"0.2.0-m2"
#define DTFS_SRV_MCGRP_EVENTS		"events"

/* GET_INFO 能力位：向用户态声明内核侧当前真正可用的控制面。 */
#define DTFS_SRV_CAP_GENL_CONTROL	(1U << 0)	/* 本 family 的命令集 */
#define DTFS_SRV_CAP_LISTENER_START	(1U << 1)	/* START/STOP 已接到 core */
#define DTFS_SRV_CAP_DEV_EXPORT		(1U << 2)	/* /dev/dtfs_srv 导出 */
#define DTFS_SRV_CAP_EVENTS		(1U << 3)	/* netlink 事件通道 */
#define DTFS_SRV_CAP_CHECKPOINT		(1U << 4)	/* M5：数据导出/checkpoint（未置位） */
#define DTFS_SRV_CAP_LOCAL_CACHE	(1U << 5)	/* 本地盘 chunk 层已启用 */

/* 事件位（EVENTS 命令的 MASK 与事件消息的 EVENT 属性共用）。 */
#define DTFS_SRV_EVENT_LISTENER_UP	(1U << 0)
#define DTFS_SRV_EVENT_LISTENER_DOWN	(1U << 1)
#define DTFS_SRV_EVENT_CONFIG_CHANGED	(1U << 2)
/* D1 收尾：extent-tree 预算跨过 90% 水位（一次性，携带 used 快照）。 */
#define DTFS_SRV_EVENT_TREE_WATERMARK	(1U << 3)
#define DTFS_SRV_EVENT_MASK		(DTFS_SRV_EVENT_LISTENER_UP | \
					 DTFS_SRV_EVENT_LISTENER_DOWN | \
					 DTFS_SRV_EVENT_CONFIG_CHANGED | \
					 DTFS_SRV_EVENT_TREE_WATERMARK)

/* SET_CONFIG 的 claim 策略位（claim 注册表的接纳策略）。 */
#define DTFS_SRV_CLAIM_EXCLUSIVE	(1U << 0)	/* 同一根只允许一个声明（默认） */
#define DTFS_SRV_CLAIM_TAKEOVER_EXPIRED	(1U << 1)	/* 允许接管过期租约（默认关） */
#define DTFS_SRV_CLAIM_POLICY_MASK	(DTFS_SRV_CLAIM_EXCLUSIVE | \
					 DTFS_SRV_CLAIM_TAKEOVER_EXPIRED)
#define DTFS_SRV_CLAIM_POLICY_DEFAULT	DTFS_SRV_CLAIM_EXCLUSIVE

/* START / SET_CONFIG 的取值范围（超出即 -EINVAL）。 */
#define DTFS_SRV_TOKEN_MAX		256U
#define DTFS_SRV_PRESSURE_WAIT_MS_MAX	600000U
#define DTFS_SRV_PRESSURE_WAIT_MS_DEFAULT 5000U
#define DTFS_SRV_MAX_BYTES_MIN		(16ULL << 20)
#define DTFS_SRV_MAX_BYTES_MAX		(1ULL << 40)

enum dtfs_srv_genl_cmd {
	DTFS_SRV_CMD_UNSPEC,
	DTFS_SRV_CMD_GET_INFO,
	DTFS_SRV_CMD_START,
	DTFS_SRV_CMD_STOP,
	DTFS_SRV_CMD_SET_CONFIG,
	DTFS_SRV_CMD_GET_STATS,
	DTFS_SRV_CMD_EVENTS,
};

/* 请求属性编号：每个命令只接受自己区间的属性，其余（NLA_REJECT 策略
 * 或超出 op->maxattr）由内核严格校验以 -EINVAL 拒绝。 */
enum dtfs_srv_genl_attr {
	DTFS_SRV_A_UNSPEC,
	/* START */
	DTFS_SRV_A_PORT,		/* u32, 1..65535（0 非法，停用走 STOP） */
	DTFS_SRV_A_BIND_ADDR,		/* string, IPv4 字面量（仅数字点分） */
	DTFS_SRV_A_AUTH_TOKEN,		/* string, ≤255B，绝不回显 */
	DTFS_SRV_A_MAX_BYTES,		/* u64, 16MiB..1TiB */
	/* SET_CONFIG */
	DTFS_SRV_A_PRESSURE_WAIT_MS,	/* u32, 0..600000 */
	DTFS_SRV_A_CLAIM_POLICY,	/* u32, DTFS_SRV_CLAIM_* 位图 */
	__DTFS_SRV_A_MAX,
};
#define DTFS_SRV_A_MAX (__DTFS_SRV_A_MAX - 1)

/* GET_INFO 应答属性。 */
enum dtfs_srv_info_attr {
	DTFS_SRV_INFO_UNSPEC,
	DTFS_SRV_INFO_FAMILY_VERSION,	/* u32 */
	DTFS_SRV_INFO_ABI_VERSION,	/* u32 = DTF1 控制通道 wire version */
	DTFS_SRV_INFO_CONTROL_VERSION,	/* string */
	DTFS_SRV_INFO_CAPABILITIES,	/* u32 DTFS_SRV_CAP_* */
	DTFS_SRV_INFO_FAMILY_ID,	/* u32 generic netlink family id */
	DTFS_SRV_INFO_EVENTS_MCGRP_ID,	/* u32 "events" 组的全局 multicast id */
	DTFS_SRV_INFO_LISTENER_RUNNING,	/* u8 */
	DTFS_SRV_INFO_LISTENER_PORT,	/* u32，0 = 未知/未运行 */
	DTFS_SRV_INFO_LISTENER_BIND_ADDR, /* string（不含凭据） */
	DTFS_SRV_INFO_MEM_CAP,		/* u64 预算上限 */
	DTFS_SRV_INFO_MEM_USED,		/* u64 当前占用 */
	DTFS_SRV_INFO_MAX_CONNS,	/* u32 连接上限 */
	DTFS_SRV_INFO_PRESSURE_WAIT_MS,	/* u32 当前 SET_CONFIG 值 */
	DTFS_SRV_INFO_CLAIM_POLICY,	/* u32 当前 SET_CONFIG 值 */
	DTFS_SRV_INFO_AUTH_REQUIRED,	/* u8：1=已配置 token（值不回传） */
	DTFS_SRV_INFO_PAD,
	__DTFS_SRV_INFO_MAX,
};

/* GET_STATS 应答属性。 */
enum dtfs_srv_stats_attr {
	DTFS_SRV_STATS_UNSPEC,
	DTFS_SRV_STATS_COUNTERS,	/* nested: 属性类型 = dtfs_srv_stat_id, u64 */
	DTFS_SRV_STATS_PAD,
	__DTFS_SRV_STATS_MAX,
};

/* EVENTS 应答/事件消息属性。 */
enum dtfs_srv_event_attr {
	DTFS_SRV_EV_UNSPEC,
	DTFS_SRV_EV_EVENT,		/* u32 DTFS_SRV_EVENT_* */
	DTFS_SRV_EV_VALUE,		/* u64 事件附加数值（端口/配置值等） */
	DTFS_SRV_EV_SEQ,		/* u64 事件序号（仅 EVENTS 应答） */
	DTFS_SRV_EV_MCAST_GROUP,	/* string，仅 EVENTS 应答 */
	DTFS_SRV_EV_MASK,		/* u32 支持的事件位，仅 EVENTS 应答 */
	DTFS_SRV_EV_PAD,
	__DTFS_SRV_EV_MAX,
};

/* 计数器 ID。编号是 ABI：与 struct dtfs_srv_stats 的字段一一对应，
 * 新增计数器只能追加在 CONNS_TOTAL 之后。 */
enum dtfs_srv_stat_id {
	DTFS_SRV_STAT_UNSPEC,
	DTFS_SRV_STAT_AUTH,
	DTFS_SRV_STAT_AUTH_FAIL,
	DTFS_SRV_STAT_LOOKUP,
	DTFS_SRV_STAT_GETATTR,
	DTFS_SRV_STAT_READDIR,
	DTFS_SRV_STAT_CREATE,
	DTFS_SRV_STAT_OPEN,
	DTFS_SRV_STAT_CLOSE,
	DTFS_SRV_STAT_READ_OPS,
	DTFS_SRV_STAT_READ_BYTES,
	DTFS_SRV_STAT_READ_BATCHES,
	DTFS_SRV_STAT_WRITE_OPS,
	DTFS_SRV_STAT_WRITE_BYTES,
	DTFS_SRV_STAT_WRITE_BATCHES,
	DTFS_SRV_STAT_SETATTR,
	DTFS_SRV_STAT_UNLINK,
	DTFS_SRV_STAT_RENAME,
	DTFS_SRV_STAT_LINK,
	DTFS_SRV_STAT_SYMLINK,
	DTFS_SRV_STAT_READLINK,
	DTFS_SRV_STAT_STATFS,
	DTFS_SRV_STAT_FSYNC,
	DTFS_SRV_STAT_HEARTBEAT,
	DTFS_SRV_STAT_ENDMOUNT,
	DTFS_SRV_STAT_CLAIM,
	DTFS_SRV_STAT_CAPS,
	DTFS_SRV_STAT_UNKNOWN_OP,
	DTFS_SRV_STAT_BAD_FRAME,
	DTFS_SRV_STAT_OP_ERRORS,
	DTFS_SRV_STAT_ERR_EBUSY,
	DTFS_SRV_STAT_ERR_EBADF,
	DTFS_SRV_STAT_ERR_ENOENT,
	DTFS_SRV_STAT_ERR_OTHER,
	DTFS_SRV_STAT_CONN_DROPS,
	DTFS_SRV_STAT_BUDGET_WAITS,
	DTFS_SRV_STAT_BUDGET_TIMEOUTS,
	DTFS_SRV_STAT_MEM_PEAK,
	DTFS_SRV_STAT_INODES_LIVE,
	DTFS_SRV_STAT_HANDLES_LIVE,
	DTFS_SRV_STAT_MOUNTS_LIVE,
	DTFS_SRV_STAT_CONNS_LIVE,
	DTFS_SRV_STAT_CONNS_TOTAL,
	DTFS_SRV_STAT_CHUNK_BYTES,	/* live unique chunk payload bytes（去重后） */
	DTFS_SRV_STAT_CHUNK_COUNT,	/* live unique chunks */
	DTFS_SRV_STAT_ZOMBIES_LIVE,	/* nlink==0 inodes in grace */
	/* 本地盘 chunk 层（追加；由 dts_stat_read 直接取 chunk/cache 计数器） */
	DTFS_SRV_STAT_MEM_PAYLOAD_BYTES,
	DTFS_SRV_STAT_DISK_TIER_CAP_BYTES,
	DTFS_SRV_STAT_DISK_TIER_USED_BYTES,
	DTFS_SRV_STAT_DISK_TIER_FREE_BYTES,
	DTFS_SRV_STAT_DISK_TIER_CHUNKS,
	DTFS_SRV_STAT_DISK_TIER_READS,
	DTFS_SRV_STAT_DISK_TIER_WRITES,
	DTFS_SRV_STAT_DISK_TIER_READ_BYTES,
	DTFS_SRV_STAT_DISK_TIER_WRITE_BYTES,
	DTFS_SRV_STAT_DISK_TIER_ERRORS,
	DTFS_SRV_STAT_DISK_TIER_TIMEOUTS,
	DTFS_SRV_STAT_EVICTIONS,
	DTFS_SRV_STAT_EVICTED_BYTES,
	DTFS_SRV_STAT_WRITEBACKS,
	DTFS_SRV_STAT_WRITEBACK_FAILURES,
	DTFS_SRV_STAT_DISK_FULL_BYPASS,
	DTFS_SRV_STAT_CHUNK_IO_ERRORS,
	DTFS_SRV_STAT_RECLAIMS,
	/* P2 收尾：盘健康门控、读时回填与预算补账（仅追加，版本不变）。 */
	DTFS_SRV_STAT_GATE_BYPASS,		/* writes kept memory-only by the gate */
	DTFS_SRV_STAT_PROMOTIONS,		/* ON_DISK chunks promoted back to memory */
	DTFS_SRV_STAT_DISK_GATE_TRIPS,
	DTFS_SRV_STAT_DISK_GATE_PROBE_OK,
	DTFS_SRV_STAT_DISK_GATE_PROBE_FAILURES,
	DTFS_SRV_STAT_TREE_BYTES_USED,		/* extent-tree budget used */
	DTFS_SRV_STAT_TREE_BYTES_CAP,
	DTFS_SRV_STAT_INDEX_BYTES_USED,		/* chunk index budget used */
	DTFS_SRV_STAT_INDEX_BYTES_CAP,
	DTFS_SRV_STAT_CONN_BUF_CAP,		/* max_conns x 1 MiB fixed bound */
	DTFS_SRV_STAT_CONN_BUF_USED,
	/* D1 收尾（仅追加）：树预算拒绝计数与 opcode×errno 骨架。
	 * DTFS_SRV_STAT_OP_ERRNO_x 为矩阵槽：BASE + op_idx*5 + class，
	 * op_idx ∈ {WRITE=10→0, WRITE_BATCH=32→1, META_BATCH=35→2, CLONE=38→3}，
	 * class ∈ {EBUSY=0, ENOMEM=1, EIO=2, EACCES=3, OTHER=4}。
	 * 骨架先覆盖上述四种 op，其余 opcode 仍走 operr_<op> 聚合。 */
	DTFS_SRV_STAT_TREE_GATE_REJECTS,	/* 树预算拒绝（可重试 EBUSY）次数 */
	DTFS_SRV_STAT_OP_ERRNO_0,
	DTFS_SRV_STAT_OP_ERRNO_1,
	DTFS_SRV_STAT_OP_ERRNO_2,
	DTFS_SRV_STAT_OP_ERRNO_3,
	DTFS_SRV_STAT_OP_ERRNO_4,
	DTFS_SRV_STAT_OP_ERRNO_5,
	DTFS_SRV_STAT_OP_ERRNO_6,
	DTFS_SRV_STAT_OP_ERRNO_7,
	DTFS_SRV_STAT_OP_ERRNO_8,
	DTFS_SRV_STAT_OP_ERRNO_9,
	DTFS_SRV_STAT_OP_ERRNO_10,
	DTFS_SRV_STAT_OP_ERRNO_11,
	DTFS_SRV_STAT_OP_ERRNO_12,
	DTFS_SRV_STAT_OP_ERRNO_13,
	DTFS_SRV_STAT_OP_ERRNO_14,
	DTFS_SRV_STAT_OP_ERRNO_15,
	DTFS_SRV_STAT_OP_ERRNO_16,
	DTFS_SRV_STAT_OP_ERRNO_17,
	DTFS_SRV_STAT_OP_ERRNO_18,
	DTFS_SRV_STAT_OP_ERRNO_19,
	/* M5 K1（仅追加）：内核导出流（KEP v1）计数器。 */
	DTFS_SRV_STAT_EXPORT_RECORDS,
	DTFS_SRV_STAT_EXPORT_QUEUE_DROPS,
	DTFS_SRV_STAT_EXPORT_BASELINE_REQUIRED,
	DTFS_SRV_STAT_EXPORT_CURSOR_EXPIRED,
	DTFS_SRV_STAT_EXPORT_CONTENT_READS,
	DTFS_SRV_STAT_EXPORT_CONTENT_BYTES,
	DTFS_SRV_STAT_EXPORT_CONTENT_MISSING,
	DTFS_SRV_STAT_EXPORT_DURABLE_ACKS,
	DTFS_SRV_STAT_EXPORT_DURABLE_EVICTIONS,
	__DTFS_SRV_STAT_MAX,
};
#define DTFS_SRV_STAT_COUNT (__DTFS_SRV_STAT_MAX - 1)

/* /dev/dtfs_srv 导出类别。 */
enum dtfs_srv_export_class {
	DTFS_SRV_EXPORT_NONE = 0,
	DTFS_SRV_EXPORT_STATS = 1,
	DTFS_SRV_EXPORT_EVENTS = 2,
	DTFS_SRV_EXPORT_CHECKPOINT = 3,	/* KEP v1 record stream (M5 K1) */
	DTFS_SRV_EXPORT_CONTENT = 4,	/* staged chunk bytes (M5 K1) */
	/* Appended (A13 exporter continuity): read-only exporter state view,
	 * one fixed-size record per read.  Available without a checkpoint
	 * claim; it is the observation surface a publisher (or the handover
	 * gate) uses to follow the export epoch/seq across a slot switch. */
	DTFS_SRV_EXPORT_STATE = 5,
	__DTFS_SRV_EXPORT_MAX,
};

#define DTFS_SRV_DEVICE_NAME	"dtfs_srv"
#define DTFS_SRV_EXPORT_PAYLOAD_MAX 4096U

/* DTFS_SRV_EXPORT_STATE payload (appended; read-only view of this slot's
 * KEP exporter).  layout_epoch is DTFS_KEP_LAYOUT_EPOCH, epoch the kernel
 * export epoch id stamped into EPOCH.aux (continuity across an A13
 * handover), next_seq the last emitted record seq. */
struct dtfs_srv_export_state_view {
	__u64 epoch;
	__u64 next_seq;
	__u64 oldest_retained;
	__u64 queue_len;
	__u64 tomb_len;
	__u64 durable_used;
	__u64 content_inflight;
	__u32 baseline_required;
	__u32 snap_dirty;
	__u32 layout_epoch;
	__u32 reserved;
};

/* 长度前缀记录头：read() 每次返回一条，payload 紧随其后。 */
struct dtfs_srv_export_rec {
	__u32 len;	/* payload 字节数（不含本 16 字节头） */
	__u32 class;	/* enum dtfs_srv_export_class，回显 */
	__u64 seq;	/* 打开后单调递增的记录序号 */
};

/* STATS 类别 payload：定长 id/value 项数组，共 DTFS_SRV_STAT_COUNT 项。 */
struct dtfs_srv_stat_item {
	__u32 id;	/* enum dtfs_srv_stat_id */
	__u32 reserved;
	__u64 value;
};

/* M5 checkpoint 导出请求（K1：flags bit0 RESUME / bit1 BASELINE / bit2 WAIT，
 * WAIT 在 K1 中接受但从不阻塞；generation = 读者已消费的最后 export seq，
 * 0 = 从下一基线开始）。 */
struct dtfs_srv_checkpoint_req {
	__u64 generation;
	__u32 flags;
	__u32 reserved;
};

/* Cursor ack: records with seq <= this have been consumed and applied; the
 * exporter may release the retained dirty-queue/tombstone entries. */
struct dtfs_srv_export_ack {
	__u64 seq;
};

/* Content read: stage chunk @cid for the next read().  @digest must equal
 * the chunk's SHA-256 identity; offset/len are bounds-checked. */
struct dtfs_srv_chunk_req {
	__u64 cid;
	__u8 digest[32];
	__u64 offset;
	__u32 len;
	__u32 flags;	/* must be 0 */
};

/* Content durability ack: status 0 = the object is durable; <0 = permanent
 * failure (the digest stays PENDING and is counted). */
struct dtfs_srv_chunk_ack {
	__u8 digest[32];
	__u32 bucket_index;
	__s32 status;
	__u32 reserved;	/* must be 0 */
};

#define DTFS_SRV_IOCTL_MAGIC 0xD7
/* arg: __u32，enum dtfs_srv_export_class（0 清除选择） */
#define DTFS_SRV_IOC_SET_EXPORT_CLASS \
	_IOW(DTFS_SRV_IOCTL_MAGIC, 1, __u32)
#define DTFS_SRV_IOC_GET_EXPORT_CLASS \
	_IOR(DTFS_SRV_IOCTL_MAGIC, 2, __u32)
/* arg: struct dtfs_srv_checkpoint_req；启动/续读 KEP 记录流 */
#define DTFS_SRV_IOC_CHECKPOINT \
	_IOW(DTFS_SRV_IOCTL_MAGIC, 3, struct dtfs_srv_checkpoint_req)
/* arg: struct dtfs_srv_export_ack（追加，M5 K1） */
#define DTFS_SRV_IOC_EXPORT_ACK \
	_IOW(DTFS_SRV_IOCTL_MAGIC, 4, struct dtfs_srv_export_ack)
/* arg: struct dtfs_srv_chunk_req（追加，M5 K1） */
#define DTFS_SRV_IOC_CHUNK_READ \
	_IOW(DTFS_SRV_IOCTL_MAGIC, 5, struct dtfs_srv_chunk_req)
/* arg: struct dtfs_srv_chunk_ack（追加，M5 K1） */
#define DTFS_SRV_IOC_CHUNK_ACK \
	_IOW(DTFS_SRV_IOCTL_MAGIC, 6, struct dtfs_srv_chunk_ack)
/* A13 H2 test surface (test_hooks=1 only; the production handover control
 * plane belongs to the arbiter, H10): serialize the whole slot state into a
 * user buffer / rebuild from one.  Not part of the frozen numbering. */
struct dtfs_srv_state_xchg {
	__u64 buf;	/* user pointer to the stream buffer */
	__u32 len;	/* buffer length (in: capacity; out: stream bytes) */
	__u32 out_len;	/* bytes produced (export) */
};
#define DTFS_SRV_IOC_STATE_EXPORT \
	_IOWR(DTFS_SRV_IOCTL_MAGIC, 32, struct dtfs_srv_state_xchg)
#define DTFS_SRV_IOC_STATE_IMPORT \
	_IOW(DTFS_SRV_IOCTL_MAGIC, 33, struct dtfs_srv_state_xchg)

int dts_control_init(void);
void dts_control_exit(void);

/*
 * A13: the /dev/dtfs_srv export device follows the slot that is actually
 * serving.  A managed slot does not own the genl family or /proc (the
 * arbiter is the control-plane owner), but the exporter is per-module state:
 * the serving slot registers the device when it is started/activated and
 * drops it when it parks for a handover, so the successor's activate() can
 * publish the node with the imported exporter state inside.  Both are
 * idempotent and sleep in process context.
 */
int dts_control_dev_register(void);
void dts_control_dev_unregister(void);

/*
 * 向 "events" multicast group 广播一条事件（骨架：可供 core 侧后续调用，
 * 当前只有 control 自身的 LISTENER_/CONFIG_ 事件使用它）。事件不带任何
 * 凭据；family 未注册时静默丢弃。
 */
int dts_control_notify(__u32 event, __u64 value);

#endif /* DTFS_SRV_CONTROL_H */
