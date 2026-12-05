/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * DTFS kernel-side FS core and DTF1 data plane.
 *
 * This module is the C kernel implementation of the DTFS server data plane
 * and filesystem core (UC-031 A23): namespace and metadata, file data,
 * handles, mounts, claims and budgets all live here, and DTF1 frames are
 * served directly from kernel threads.  The Rust dtfs-server keeps only the
 * control plane (configuration, lifecycle, metrics, BOS checkpointing).
 *
 * The wire protocol is frozen in kernel/WIRE.md; include dtf1_proto.h for the
 * frame layouts.  No wire structure may be changed here.
 */
#ifndef DTFS_SRV_H
#define DTFS_SRV_H

#include <linux/types.h>
#include <linux/workqueue.h>
#include <linux/atomic.h>
#include <linux/ktime.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/refcount.h>
#include <linux/rwsem.h>
#include <linux/socket.h>
#include <linux/spinlock.h>

#include "dtfs_srv_chunk.h"
#include <linux/wait.h>
#include <linux/xarray.h>

#include "dtf1_proto.h"
#include "dtfs_srv_abi.h"

/* D10b: dispatch context for backpressure throttle logs — the opcode and
 * common target inode of the request currently being served on this CPU.
 * Set around dts_dispatch(); read from the budget-admission and extent-tree
 * watermark log sites so a dump can attribute the throttle without
 * correlating timestamps. Diagnostic only; a stale value can at worst
 * mislabel a log line. */
struct dts_bp_ctx {
	u32 op;
	u32 pad;
	u64 target;
};
DECLARE_PER_CPU(struct dts_bp_ctx, dts_bp_ctx);
static inline void dts_bp_ctx_set(u16 op, u64 target)
{
	this_cpu_write(dts_bp_ctx.op, op);
	this_cpu_write(dts_bp_ctx.target, target);
}
static inline u32 dts_bp_op(void)
{
	return this_cpu_read(dts_bp_ctx.op);
}
static inline u64 dts_bp_target(void)
{
	return this_cpu_read(dts_bp_ctx.target);
}

struct dts_tree;

#define DTS_NAME_MAX 255U
#define DTS_ROOT_INO 1ULL
#define DTFS_BATCH_HEADER_BYTES ((u32)sizeof(struct dtfs_batch_header))
#define DTFS_BATCH_ITEM_BYTES ((u32)sizeof(struct dtfs_batch_item))
#define DTFS_BATCH_REPLY_BYTES ((u32)sizeof(struct dtfs_batch_reply))
/* Bounded payload buffer per connection (frozen frame limit).  This stays
 * the bound for every reply, record and chunk-store payload; only the
 * inbound write frames may exceed it under DTS_FRAME_MAX below. */
#define DTS_PAYLOAD_MAX DTFS_MAX_PAYLOAD
/* W2 write-frame geometry (2026-11-20): the per-connection receive buffer
 * and the inbound frame validation accept WRITE(10)/WRITE_BATCH(32) payloads
 * up to the negotiated maximum (DTFS_CAP_WRITE_FRAME_4M).  The buffer is
 * vmalloc'd, so the extra address space is backed by pages only as frames
 * are actually received (an idle connection stays at ~1 MiB resident). */
#define DTS_FRAME_MAX DTFS_WRITE_FRAME_MAX
#define DTS_VERSION DTFS_VERSION
/* 120 s mount lease, 30 s client heartbeat (kernel/WIRE.md). */
#define DTS_LEASE_MS 120000U
#define DTS_TOMBSTONE_MS 300000U
/* B12: an accepted socket's send has no timeout by default; a peer that
 * stops reading (dead slot whose socket is not closed yet) would otherwise
 * block its connection thread -- and its module pin -- forever.  Matches
 * the client's 30 s exchange deadline (DTFS_TIMEOUT, WIRE.md). */
#define DTS_CONN_SND_TIMEOUT_MS 30000U
/* B12: an accepted connection that never AUTHs is released after this long;
 * the kernel client authenticates immediately after connect, so this only
 * fires for peers that vanished between the handshake and AUTH. */
#define DTS_CONN_AUTH_TIMEOUT_MS 30000U
/* Default and hard upper bound for concurrent DTF1 client connections. */
#define DTS_DEFAULT_MAX_CONNS 4096U
#define DTS_MAX_CONNS_MAX 16384U
/* Rule out overflow and absurd sizes before touching the page store. */
#define DTS_MAX_FILE_SIZE (1ULL << 44)
/* Default server-allocated inode-number ceiling; the max_inodes module
 * parameter overrides it within [MIN, MAX].  MAX stays below the client
 * ino-lease base at 2^40 (dtf1_proto.h DTFS_INO_LEASE_BASE). */
#define DTS_MAX_INODES 1048576UL
#define DTS_MAX_INODES_MIN 65536UL
#define DTS_MAX_INODES_MAX (1UL << 30)
/* Advisory inode-space size reported by STATFS.  Inode numbers are handed
 * out through client ino leases based at 2^40 (see dts_ino_lease_alloc), so
 * the server-allocated max_inodes range is not the real bound and the
 * historical f_files=DTS_MAX_INODES under-reported a namespace that already
 * held >1.2M inodes.  The real bound is the memory budget; report a large
 * explicit space plus the live count so df -i stays meaningful. */
#define DTS_STATFS_INODES (1ULL << 48)

enum dts_kind {
	DTS_KIND_REG = 1,
	DTS_KIND_DIR = 2,
	DTS_KIND_SYMLINK = 3,
	DTS_KIND_FIFO = 4,
	DTS_KIND_SOCK = 5,
	DTS_KIND_CHR = 6,
	DTS_KIND_BLK = 7,
};

struct dts_dirent {
	struct list_head node;
	struct list_head ck_node;	/* creation-order list for READDIR_COOKIE */
	/* B14 window 8: name-index chain (O(1) lookup/insert/remove). */
	struct hlist_node hnode;
	u32 len;
	u64 ino;
	/* Stable cursor token: assigned from a global monotonic counter when
	 * the entry is created and never changed for its lifetime, so a
	 * multi-call readdir neither skips nor repeats entries while the
	 * directory is being mutated (legacy READDIR's index cursor does
	 * both). */
	u64 cookie;
	char name[];		/* NUL terminated, len excludes the NUL */
};

struct dts_inode {
	u64 ino;
	u32 kind;
	u32 mode;		/* permission/special bits only (07777) */
	u32 uid;
	u32 gid;
	u32 nlink;
	u32 rdev;
	u64 parent;		/* directory containing this inode, 0 for root */
	u64 size;
	/* Pending-truncate watermark (H2): the first extent offset whose stale
	 * mapping could not be released when a shrink hit budget pressure.
	 * While nonzero, growing the file past it must first retry the release
	 * (or fail EBUSY) so a truncate never resurrects old bytes.  0 = none. */
	u64 trunc_watermark;
	u64 atime_ns;
	u64 mtime_ns;
	u64 ctime_ns;
	u64 generation;
	unsigned long zombie_expires;	/* 0 = live; else reap deadline after nlink==0 */
	refcount_t refs;	/* 1 for the inode table + one per handle/op */
	struct dts_tree *tree;	/* COW extent tree (dtfs_srv_tree.c), may be NULL */
	struct list_head xattrs;	/* struct dts_xattr entries, budget charged */
	struct mutex lock;	/* file data, size and timestamps */
	/* Volatile snapshot copy (opcode 45): content and namespace are frozen;
	 * every mutating op returns EROFS.  Never set on live-namespace inodes. */
	bool snap_owned;
	/* M5 K1: queued on the export dirty set (one entry per inode; the
	 * exporter clears it when the inode's absolute record group has been
	 * emitted and a generation recheck found no concurrent change). */
	bool export_dirty;
	union {
		struct {
			/* B14 window 8: insertion order.  The table used to be
			 * kept name-sorted with a linear position scan per insert
			 * (O(N) per create/unlink -> quadratic over a million-
			 * entry directory); readdir order is not a contract and
			 * READDIR_COOKIE has its own creation-order list. */
			struct list_head entries;
			struct list_head ck_entries;	/* creation order (cookies) */
			struct hlist_head *name_hash;	/* B14 w8: O(1) by name */
			u32 name_mask;			/* buckets - 1, 0 = none */
			u32 nentries;
		} dir;
		struct {
			struct xarray pages;		/* index -> struct page* */
		} file;
		struct {
			char *target;
			u32 len;
		} symlink;
		/* A10-C1 sub-chunk write buffer (REG only, dtfs_srv_tree.c):
		 * partial-granule writes collect in per-extent buffers until the
		 * granule is complete or a barrier flushes it, instead of paying a
		 * full-granule read-modify-write per write.  The list is protected
		 * by inode->lock like every other byte of the file data path; the
		 * union keeps sizeof(struct dts_inode) unchanged (the A13 state
		 * import budget equation is sizeof-based). */
		struct {
			struct list_head wbufs;	/* struct dts_wbuf, MRU at head */
			u64 wbuf_bytes;		/* buffer bytes charged here */
			u32 wbuf_count;		/* live buffers (0 = fast skip) */
		} reg;
	} u;
};

/* Per-inode extended attribute: name bytes immediately followed by value bytes. */
struct dts_xattr {
	struct list_head node;
	u32 nlen;
	u32 vlen;
	u64 charge;		/* budget charged for this entry */
	u8 data[];		/* name[nlen] followed by value[vlen] */
};

struct dts_handle {
	u64 fh;
	u64 ino;
	u64 mount_id;
	u32 uid;
	u32 open_flags;
	bool pin;		/* TMPFILE pin handle (holds the inode alive) */
	struct dts_inode *inode;
};

/* G11 W1 / H28: JOURNAL(42) v2 frame-generation fence state, per mount.
 * journal_next_seq is the stream position this mount's journal resumes at
 * (0 = no v2 frame adopted a position yet); the ring replays the errno
 * vector of the last few applied frames so a frame retried after a lost
 * response is answered exactly once without re-applying its records.
 * State is reset whenever a new claim epoch is granted: the client's
 * journal stream restarts under the new server generation, and frames from
 * the old generation must fence (-ESTALE), never apply. */
#define DTS_JOURNAL_RING 8U
struct dts_journal_frame_rec {
	u64 base_seq;
	u32 count;
	u32 reserved;
	u32 errno[DTFS_JOURNAL_BIG_ITEMS];
};

struct dts_mount {
	struct list_head node;
	u64 mount_id;
	u32 uid;
	unsigned long last_seen;
	u64 claim_root;
	u64 claim_epoch;
	u32 claim_flags;
	u32 granted_flags;
	/* JOURNAL v2 stream fence (see struct dts_journal_frame_rec). */
	u64 journal_next_seq;
	u32 journal_ring_next;
	struct dts_journal_frame_rec journal_ring[DTS_JOURNAL_RING];
	/* A13 H1 fail-closed unload: one module reference per live mount, so
	 * rmmod returns EBUSY instead of destroying live namespace state.
	 * The flag makes the put exactly matched to the get and lets the
	 * test-only waive hook emulate a server crash. */
	bool pinned;
	/* D9 可观测性：挂载 owner 身份（tgid 与 active pidns inode 号）。pod 内
	 * dtfs-csi 自建挂载与主机挂载靠它区分；老客户端不携带时为 0（未知）。
	 * L3：由首个 AUTH 记录（新挂载），此后的重连——包括 kworker 上下文
	 * 发起的写回/心跳重连——一律保留这份记录，不得覆写。 */
	u32 owner_pid;
	u64 owner_pidns;
};

struct dts_tombstone {
	struct list_head node;
	u64 mount_id;
	unsigned long expires;
	/* W7 resurrect-not-fence: true when the tombstone was created by mount
	 * lease expiry (the holder froze or the link black-holed).  A returning
	 * holder of an expired mount revives it on AUTH; an ENDMOUNT tombstone
	 * (false) keeps fencing so a cleanly ended mount id cannot silently
	 * come back. */
	bool expired;
	/* A never-claimed record reclaimed because its last connection closed
	 * (failed mount attempt).  There is no claim or handle state worth
	 * fencing: the same uid may drop this tombstone on AUTH and re-create
	 * the record (gate walk clients AUTH-only with one fixed mount_id),
	 * while any other AUTH still gets -ESTALE.  Imported and ENDMOUNT
	 * tombstones keep unclaimed == false and their historical fencing. */
	bool unclaimed;
	/* The expiring mount's claim identity: a returning holder on the same
	 * root resumes the same generation (its client must see no epoch move,
	 * or it purges staged/writeback state the server never lost).  The
	 * journal ring/dedup watermark are not carried; after reclaim the
	 * mount is a fresh stream and the v2 fence accepts any base_seq. */
	u64 claim_root;
	u64 claim_epoch;
	u32 claim_flags;
	u32 granted_flags;
	u32 uid;	/* AUTH uid of the reclaimed record (unclaimed fences) */
};

struct dts_zombie {
	struct list_head node;
	u64 ino;
	unsigned long expires;
};

struct dtfs_srv_stats {
	/* Raw per-opcode census (index = DTF1 opcode).  The named counters
	 * below are handler-specific and missed the atomic-open / batch
	 * opcodes; this array is the authoritative op mix. */
	atomic64_t opcode_count[DTFS_OPCODE_MAX + 1];
	atomic64_t auth;
	atomic64_t auth_fail;
	atomic64_t lookup;
	atomic64_t lookup_batches;
	atomic64_t lookup_batch_items;
	atomic64_t ino_leases;
	atomic64_t journal_batches;
	atomic64_t journal_items;
	/* JOURNAL v2 (G11 W1/H28): frames carrying a valid frame generation,
	 * full-frame replays answered from the errno ring, frames fenced by a
	 * generation/gap mismatch, and records rejected by a per-record v2
	 * conflict guard (-ESTALE). */
	atomic64_t journal_v2_frames;
	atomic64_t journal_replays;
	atomic64_t journal_fenced;
	atomic64_t journal_conflicts;
	atomic64_t lookup_open;
	atomic64_t getattr;
	atomic64_t readdir;
	atomic64_t create;
	atomic64_t open;
	atomic64_t close;
	atomic64_t read_ops;
	atomic64_t read_bytes;
	atomic64_t read_batches;
	atomic64_t write_ops;
	atomic64_t write_bytes;
	atomic64_t write_batches;
	/* W2: largest inbound WRITE/WRITE_BATCH frame payload received (bytes).
	 * The VM gate proves the negotiated 4 MiB geometry with this and the
	 * client-side wb_frame_max_bytes census. */
	atomic64_t write_frame_max;
	atomic64_t setattr;
	atomic64_t unlink;
	atomic64_t rename;
	atomic64_t link;
	atomic64_t symlink;
	atomic64_t readlink;
	atomic64_t statfs;
	atomic64_t fsync_ops;
	atomic64_t heartbeat;
	atomic64_t endmount;
	atomic64_t claim;
	atomic64_t caps;
	/* PRD digest-xattr (D01): content-digest xattrs removed by the
	 * server-authoritative invalidation before a mutating frame was
	 * acked (READ/BATCH never touch it; SETXATTR can re-arm it). */
	atomic64_t digest_xattr_drops;
	/* D01-C5 content-version precondition: digest SETXATTRs rejected with
	 * -EAGAIN because the client's claimed generation no longer matched
	 * (a content change landed between its hash and the set). */
	atomic64_t digest_xattr_gen_rejects;
	/* Journaled XATTR_SET/RM records: applied ok / failed server-side.
	 * Diagnostic split for the digest-xattr producer (the client journal
	 * reports only aggregate applied counts). */
	atomic64_t journal_xattr_sets;
	atomic64_t journal_xattr_errors;
	/* MOUNT_PREFETCH(44): sessions/cursors served, directory records and
	 * entries emitted (PF-4 srv side; client-side counters live in
	 * /proc/dtfs-<id>/stats). */
	atomic64_t prefetch_ops;
	atomic64_t prefetch_dirs;
	atomic64_t prefetch_entries;
	atomic64_t prefetch_hot;
	/* SNAPSHOT(45) volatile registry (prd/kernel-snapshot.md):
	 * snapshots_live = registry entries; snapshot_inodes = detached inodes
	 * owned by those entries (returns to 0 at delete). */
	atomic64_t snapshots_live;
	atomic64_t snapshot_inodes;
	atomic64_t snapshot_creates;
	atomic64_t snapshot_clones;
	atomic64_t snapshot_deletes;
	atomic64_t snapshot_list_ops;
	/* A11-C3 memory-copy accounting (server half): bytes passed through
	 * in-memory copies on the data paths a 4 KiB random overwrite (and its
	 * read-modify-write) traverses.  memcopy_bytes is the grand total; the
	 * per-category counters split it by path, and memcopy_ops* count copy
	 * sites (one increment per invocation, never a per-byte loop).  Exposed
	 * in /proc/dtfs-srv/stats only: the netlink STATS ABI is frozen. */
	atomic64_t memcopy_bytes;
	atomic64_t memcopy_bytes_recv;	/* write payload recv -> frame buffer */
	atomic64_t memcopy_bytes_rmw;	/* RMW extent read + zero-fill + user copy */
	atomic64_t memcopy_bytes_chunk;	/* chunk identity hash + store copy */
	atomic64_t memcopy_bytes_reply;	/* read reply bytes out of chunks */
	atomic64_t memcopy_ops;
	atomic64_t memcopy_ops_recv;
	atomic64_t memcopy_ops_rmw;
	atomic64_t memcopy_ops_chunk;
	atomic64_t memcopy_ops_reply;
	atomic64_t unknown_op;
	atomic64_t bad_frame;
	atomic64_t op_errors;
	atomic64_t err_ebusy;
	atomic64_t err_ebadf;
	atomic64_t err_enomem;
	atomic64_t err_enoent;
	atomic64_t err_other;
	atomic64_t conn_drops;
	/* D9/L3: AUTH 审计——owner_keeps 统计「已有 owner 记录的挂载上收到
	 * AUTH 并保留原记录」的次数（每个重连/新连接各一次）；owner_conflicts
	 * 是其中载荷与记录不一致、被保留规则忽略的次数（kworker 重连的典型
	 * 形态）。只增不改，供 vm-srv 回归与运维判定。 */
	atomic64_t owner_keeps;
	atomic64_t owner_conflicts;
	atomic64_t budget_waits;
	atomic64_t budget_timeouts;
	atomic64_t mem_peak;
	atomic64_t inodes_live;
	atomic64_t handles_live;
	/* Rank 9 (A10) lock-path observability: transient inode puts that took
	 * the shared fast path vs the exclusive reap path, handle lookups served
	 * without the redundant inode lookup, and CREATE admissions whose
	 * (possibly sleeping) budget reservation ran outside ns_lock. */
	atomic64_t inode_put_fast;
	atomic64_t inode_put_slow;
	atomic64_t handle_fast;
	atomic64_t create_credit_hoisted;
	atomic64_t mounts_live;
	atomic64_t conns_live;
	atomic64_t conns_total;
	/* A13 H1 park gate observability: parks requested/completed, resumes,
	 * park deadlines that expired with a connection still busy, and the
	 * subset of parks that caught a half-received frame (the H3 handover
	 * cursor case). */
	atomic64_t park_count;
	atomic64_t park_timeouts;
	atomic64_t park_resumes;
	atomic64_t park_mid_frame;
	/* M5 K1 export (KEP v1) observability: records emitted, dirty marks
	 * dropped by queue overflow, baseline degradations, expired reader
	 * cursors, content reads/bytes/misses and durable-ack accounting. */
	atomic64_t export_records;
	atomic64_t export_queue_drops;
	atomic64_t export_baseline_required;
	atomic64_t export_cursor_expired;
	atomic64_t export_content_reads;
	atomic64_t export_content_bytes;
	atomic64_t export_content_missing;
	atomic64_t export_durable_acks;
	atomic64_t export_durable_evictions;
	/* Bounded in-flight content requests (backpressure signal). */
	atomic_t export_content_inflight;
	/* Filled by dts_stats_snapshot() from the chunk store / zombie list at
	 * snapshot time; never incremented on this copy. */
	atomic64_t chunk_bytes;
	atomic64_t chunk_count;
	atomic64_t zombies_live;
	/* Transport byte census on accepted client connections (full frame
	 * bytes, 56-byte headers included).  /proc-only like the memcopy
	 * counters: the netlink STATS ABI and the KEP STATS payload are frozen,
	 * and these are appended after every exported field. */
	atomic64_t wire_rx_bytes;
	atomic64_t wire_tx_bytes;
	/* A10-C1 per-chunk write buffer (dtfs_srv_tree.c): user bytes accepted
	 * into buffers, COW flushes of complete/evicted granules, the one-time
	 * old-chunk loads that replace the per-write RMW read, LRU evictions,
	 * admissions refused by the byte caps (legacy RMW fallback) and buffers
	 * dropped because a full-granule write superseded them.  /proc-only,
	 * appended after every exported field like the counters above. */
	atomic64_t wbuf_buffered_bytes;
	atomic64_t wbuf_flushes;
	atomic64_t wbuf_flushed_bytes;
	atomic64_t wbuf_loads;
	atomic64_t wbuf_load_bytes;
	atomic64_t wbuf_evictions;
	atomic64_t wbuf_evicted_bytes;
	atomic64_t wbuf_fallbacks;
	atomic64_t wbuf_discards;
};

struct proc_dir_entry;

struct dtfs_srv_state {
	struct rw_semaphore ns_lock;
	struct xarray inodes;
	u64 next_ino;
	/* Monotonic version marker: bumped after every successful mutation
	 * opcode (namespace and data writes, advisory -- MOUNT_PREFETCH replies
	 * carry it as `generation` and the kernel client treats it as
	 * diagnostics today; it is not a per-inode invalidation version). */
	atomic64_t ns_gen;
	/* Client-local ino leases start high above the server-allocated range
	 * (2026-11-12 local-first metadata). */
	atomic64_t lease_cursor;
	u64 root_ino;

	/* nlink==0 但仍在宽限期的 inode（overlay 的 rename-over/copy-up 会按 ino
	 * 重开旧文件；Rust server 的 120s 僵尸宽限在内核态的对等实现）。 */
	struct list_head zombies;
	spinlock_t zombie_lock;
	struct delayed_work zombie_work;
	atomic64_t zombies_live;

	struct mutex handle_lock;
	struct xarray handles;
	u64 next_fh;
	/* Monotonic source of readdir cookies (see struct dts_dirent). */
	atomic64_t dirent_seq;

	struct mutex mount_lock;
	struct list_head mounts;
	struct list_head tombstones;

	atomic64_t used_bytes;
	u64 cap_bytes;
	wait_queue_head_t budget_wait;

	struct socket *listener;
	struct task_struct *accept_task;
	struct mutex conn_lock;
	struct list_head conns;
	wait_queue_head_t conn_wait;
	unsigned int conn_limit;

	/* A13 H1 park gate (park-before-recv): park_requested stops the accept
	 * thread and parks every connection thread at a request boundary (or
	 * mid-frame with its rx cursor preserved); parked_conns counts threads
	 * that reached the boundary, park_wake releases them on resume and
	 * park_stop aborts the wait during module stop.  Parked sockets are
	 * never shut down or closed -- handover (H3) keeps them alive. */
	atomic_t park_requested;
	atomic_t parked_conns;
	atomic_t park_stop;
	/* A13 H3: a handover retired this slot.  Parked connection threads
	 * wake, leave their sockets to the successor (release skips socket
	 * shutdown) and exit; never cleared. */
	atomic_t park_detach;
	wait_queue_head_t park_wake;

	struct proc_dir_entry *proc_dir;
	struct dtfs_srv_stats stats;
};

extern struct dtfs_srv_state dtfs_srv;

/* One memory-copy accounting point (A11-C3): accumulate by byte count per
 * copy site.  Callers pass the category and its per-op partner; the grand
 * total and the op census move with every accounted copy. */
static inline void dts_memcopy_account(atomic64_t *category,
				       atomic64_t *ops, u64 bytes)
{
	if (!bytes)
		return;
	atomic64_add(bytes, category);
	atomic64_add(bytes, &dtfs_srv.stats.memcopy_bytes);
	atomic64_inc(&dtfs_srv.stats.memcopy_ops);
	atomic64_inc(ops);
}

/* Bootstrap parameters shared with proto.c (M1; netlink takes over in M2). */
extern unsigned int dts_param_port;
extern char *dts_param_bind_addr;
extern unsigned int dts_param_max_conns;
extern char *dts_param_auth_token;
extern unsigned int dts_param_zombie_grace_ms;

/* ---- dtfs_srv_slot.c (A13 H3 managed-slot engine) ---- */
struct dtfs_arbiter_ops_v1;
struct dtfs_slot_conn_env;

struct dts_slot_state {
	struct dtfs_arbiter_ops_v1 *core;	/* NULL = standalone module */
	u64 slot_id;
	u32 state;		/* enum dtfs_slot_state */
	bool registered;
	bool managed;		/* arbiter present; control plane is its job */
	bool handover;		/* park()..commit()/resume() window */
	bool state_down;	/* FS state already torn down (retire/abort) */
	/* A13 H4: import_state() rebuilt this slot's FS state and
	 * adopt_env() took over listener/connections; abort_import() must
	 * dismantle them (a pre-import abort leaves the slot reusable). */
	bool imported;
	bool adopted;
	u64 epoch;
	/* A13 H10: arbiter-owned per-epoch counter block and request sample
	 * ring (ABI minor >= 2).  Both are shared memory valid until the
	 * arbiter seals/discards the epoch; NULL when accounting is off. */
	struct dtfs_epoch_block *epoch_blk;
	struct dtfs_req_ring *ring;
	/* imported stream kept alive until adopt_env() consumed its
	 * HANDOVER_ENV tail */
	u8 *pending_blob;
	u32 pending_len;
	u64 pending_listener_token;
	u32 pending_conn_count;
	const struct dtfs_slot_conn_env *pending_conn_envs;
	const u8 *pending_conn_bytes;
	u32 pending_conn_bytes_len;
};
extern struct dts_slot_state dts_slot;
bool dts_slot_arbiter_present(void);
int dts_slot_attach_arbiter(void);
void dts_slot_detach_arbiter(void);
/* core.c: one-shot FS state teardown used by retire/abort (module exit
 * skips its own copy once this ran). */
void dts_slot_state_teardown(void);

/* ---- core.c ---- */
int dts_budget_reserve(u64 bytes);
int dts_budget_reserve_timeout(u64 bytes, unsigned int timeout_ms);
int dts_budget_try_reserve(u64 bytes);
void dts_budget_release(u64 bytes);
/* Data-path admission deadline (module parameter chunk_wait_ms).  The chunk
 * store may sleep on it under inode->lock; namespace-lock call sites keep
 * their short pressure_wait_ms + client-retried EBUSY instead. */
unsigned int dts_budget_data_wait_ms(void);
struct dts_inode *dts_inode_get(u64 ino);
struct dts_inode *dts_inode_get_locked(u64 ino);	/* ns_lock held */
void dts_inode_put(struct dts_inode *inode);
void dts_inode_put_locked(struct dts_inode *inode);	/* ns_lock write held */
void dts_put(struct dts_inode *inode);
void dts_put2(struct dts_inode *a, struct dts_inode *b);
void dts_inode_touch(struct dts_inode *inode, bool mtime);
void dts_stat_fill(struct dtfs_stat *stat, const struct dts_inode *inode);
struct dts_dirent *dts_dirent_find(struct dts_inode *dir, const char *name, u32 len);
void dts_dirent_free(struct dts_dirent *de);
int dts_name_valid(const char *name, u32 len);
struct dts_inode *dts_create_inode_at(struct dts_inode *dir, const char *name, u32 len,
				      u32 kind, u32 mode, u32 uid, u32 gid,
				      u32 rdev, const char *target, u32 target_len,
				      u64 ino);
struct dts_inode *dts_create_inode(struct dts_inode *dir, const char *name, u32 len,
				   u32 kind, u32 mode, u32 uid, u32 gid,
				   u32 rdev, const char *target, u32 target_len);
/* Rank 9 (A10): pre-paid data-budget credit for one namespace entry
 * (dirent + inode).  The CREATE handler reserves it before taking ns_lock so
 * the (possibly sleeping) admission never runs under the namespace lock; the
 * credited create consumes both charges, and every free path releases them
 * exactly like the internally charged path. */
struct dts_create_credit {
	u64 dirent;	/* sizeof(struct dts_dirent) + name_len + 1 */
	u64 inode;	/* sizeof(struct dts_inode) */
};
struct dts_inode *dts_create_inode_credited(struct dts_inode *dir,
					    const char *name, u32 len,
					    u32 kind, u32 mode, u32 uid,
					    u32 gid, u32 rdev,
					    const char *target,
					    u32 target_len,
					    const struct dts_create_credit *credit);
struct dts_inode *dts_create_unnamed(struct dts_inode *dir, u32 kind, u32 mode,
				     u32 uid, u32 gid);
int dts_unlink_inode(struct dts_inode *dir, const char *name, u32 len, bool rmdir);
int dts_rename_inode(struct dts_inode *old_dir, const char *old_name, u32 old_len,
		     struct dts_inode *new_dir, const char *new_name, u32 new_len,
		     unsigned int flags);
int dts_link_inode(struct dts_inode *inode, struct dts_inode *dir,
		   const char *name, u32 len);
struct dts_handle *dts_handle_open(struct dts_inode *inode, u64 mount_id, u32 uid,
				   u32 flags, u64 dup_fh, bool pin);
int dts_handle_close(u64 fh, u64 mount_id);	/* ns_lock write held */
/* 控制通道（dtfs_srv_control.c）绑定的强实现入口。 */
int dts_start_listener(u32 port, const char *bind_addr, const char *token,
		       u64 max_bytes);
void dts_stop_listener(void);
struct dtfs_srv_stats;
void dts_stats_snapshot(struct dtfs_srv_stats *out);

/* D1: per-opcode error counts live outside struct dtfs_srv_stats so the
 * stats snapshot (whole-struct stack copy in the control path) keeps its
 * frame budget; procfs reads them directly. */
extern atomic64_t dts_opcode_err[DTFS_OPCODE_MAX + 1];

/* D1 收尾：opcode×errno 骨架矩阵（op: WRITE/WRITE_BATCH/META_BATCH/CLONE,
 * class: EBUSY/ENOMEM/EIO/EACCES/OTHER）。索引约定见 dtfs_srv_control.h 的
 * DTFS_SRV_STAT_OP_ERRNO_* 注释；计数在 dispatch 错误分类处累加。 */
#define DTS_OP_ERRNO_OPS	4
#define DTS_OP_ERRNO_CLASSES	5
extern atomic64_t dts_op_errno[DTS_OP_ERRNO_OPS][DTS_OP_ERRNO_CLASSES];

/* Live between-chunk MOUNT_PREFETCH cursors (registry occupancy). */
unsigned int dts_pf_cursors_live(void);
/* B13 hot manifest (mount-time heat source): one ranked hot inode from the
 * recent-read sketch (proto.c).  dts_hot_manifest_snapshot() fills @out with
 * up to @max entries ranked by recent reads (desc, ino asc), reports the
 * count written through @out_n, and returns 0 (a stopped sketch is a
 * well-formed zero) or -ENOMEM (fail-closed: callers must not render an
 * allocation failure as an empty hot set).  The /proc/dtfs-srv/hot_manifest
 * renderer (core.c) resolves each ino's kind/size and aggregates hot-file
 * parents into hot directories; the format is a bounded text manifest
 * (empty table = zero hotspots). */
struct dts_hot_manifest_entry {
	u64 ino;
	u32 recent;
};
int dts_hot_manifest_snapshot(struct dts_hot_manifest_entry *out, u32 max,
			      u32 *out_n);
/* xattr storage; callers hold inode->lock.  flags: XATTR_CREATE/XATTR_REPLACE. */
/* ---- journal (local-first metadata) ---- */
void dts_ino_lease_alloc(u64 *base, u32 *count);
int dts_xattr_set(struct dts_inode *inode, const char *name, u32 nlen,
		  const void *value, u32 vlen, u32 flags);
int dts_xattr_get(struct dts_inode *inode, const char *name, u32 nlen,
		  u8 *out, u32 *out_len);
int dts_xattr_list(struct dts_inode *inode, u8 *out, u32 size, u32 *out_len);
int dts_xattr_remove(struct dts_inode *inode, const char *name, u32 nlen);
/* PRD digest-xattr (feature 1): drop the configured content-digest xattr
 * (module param `digest_xattr_name`, empty/invalid = inert) before a
 * data/content mutation is acked.  Callers hold inode->lock, which also
 * serializes this against a concurrent SETXATTR of the same name (PRD
 * 2.3 last-writer contract).  A successful removal bumps
 * stats.digest_xattr_drops. */
void dts_digest_xattr_drop(struct dts_inode *inode);
/* D01-C5: true when @name (nlen bytes) is the configured content-digest
 * xattr name (module param `digest_xattr_name`; inert = false).  Used to
 * scope the SETXATTR expected-generation precondition to the digest. */
bool dts_digest_xattr_same(const void *name, u32 nlen);
int dts_handle_acquire(u64 fh, u64 ino, u64 mount_id, struct dts_inode **out,
		       u32 *open_flags);
/* H15a 收尾：按 fh 解析 inode 号（0 = 无此句柄），供 claim 门禁 ino==0 用。 */
u64 dts_handle_ino(u64 fh);
struct dts_mount *dts_mount_get(u64 mount_id, u32 uid);
struct dts_mount *dts_mount_find(u64 mount_id);
void dts_mount_touch(struct dts_mount *mount);
/* D9/L3：记录挂载 owner（tgid/active pidns 号）。只有尚未记录 owner 的
 * 挂载（新挂载的首个 AUTH）接受新载荷；已有记录的重连保留原身份。返回
 * true 表示保留了既有记录，@conflict 报告被忽略的载荷与记录不一致。 */
bool dts_mount_set_owner(u64 mount_id, u32 owner_pid, u64 owner_pidns,
			 bool *conflict);
/* L3 vm-srv 回归设施（仅 test_hooks=1 时经 /proc/dtfs-srv/drop_conns 暴露）：
 * 关闭所有现存客户端连接但保留 listener，强制客户端在其当前上下文（含
 * kworker 写回/心跳）重连并重发 AUTH。 */
void dts_drop_conns(void);
/* B12：挂载被回收（ENDMOUNT 或租约到期）后，属于它的连接已无主，主动
 * shutdown 并唤醒，令连接线程在有界时间内退出并释放模块 pin。挂载号
 * 已不存在时同样适用（幂等）；handover 中的 socket 移交路径不走这里
 * （import 回滚传 tombstone=false，且 park 期间直接拒绝）。 */
void dts_conns_drop_mount(u64 mount_id);
int dts_mount_heartbeat(u64 mount_id);
int dts_claim(u64 mount_id, u64 root_ino, u32 flags,
	      struct dtfs_claim_reply *reply);
/* test_hooks module parameter (core.c); gates the destructive test-only
 * control files/ioctls. */
bool dts_test_hooks(void);
/* A13 H1 (test-only, test_hooks=1): release every mount/conn module pin so
 * rmmod succeeds with live state -- the vm-srv H28 phase uses this to
 * emulate a server crash/restart, which the pins otherwise (correctly)
 * make impossible.  Never call this outside a test hook. */
void dts_pins_waive(void);
/* Connection half of dts_pins_waive(): clears every conn pin (proto.c). */
void dts_conn_pins_waive(void);
/* ---- JOURNAL(42) v2 frame-generation fence (core.c) ----
 * dts_journal_frame_begin() validates a v2 frame against the mount's current
 * claim epoch and dedup watermark: 0 = apply the frame, 1 = full replay
 * (out_errno filled and the records must NOT be applied), negative errno =
 * fence the frame (-ESTALE stale generation/unknown mount, -EPROTO stream
 * gap/overlap, -EINVAL seq overflow).
 * dts_journal_frame_done() records an applied frame's errno vector and
 * advances the watermark; a concurrently re-claimed or expired mount simply
 * discards the state (the client retires its stream on the epoch move). */
int dts_journal_frame_begin(u64 mount_id, u64 frame_epoch, u64 base_seq,
			    u32 count, u32 *out_errno, u32 *skip_out);
void dts_journal_frame_done(u64 mount_id, u64 frame_epoch, u64 base_seq,
			    const u32 *errno_vec, u32 count);
/* Claim enforcement (H12): enabled by the claim_enforce module parameter
 * (default on).  dts_claim_gate() is the per-op check: it returns -EACCES when
 * @target_ino is at or below a live exclusive claim root owned by a different
 * mount, so the exclusive client's single-writer premise actually holds. */
bool dts_claim_enforce(void);
int dts_claim_gate(u64 mount_id, u64 target_ino);
void dts_mounts_expire(void);
void dts_mount_reclaim(u64 mount_id, bool tombstone, bool require_expired);
/* Release a never-claimed mount record when its last bound connection
 * closes (failed mount attempt; core.c, called from dts_conn_release). */
void dts_mount_reclaim_unclaimed(u64 mount_id);
int dts_ns_init(void);
void dts_ns_exit(void);

/* ---- file.c ---- */
int dts_file_read(struct dts_inode *inode, u64 offset, u32 size, u8 *out, u32 *out_len);
/* Rank 11: pinned direct read; returns 1 when served from pinned chunk
 * memory, 0 when the caller must fall back to dts_file_read(). */
int dts_file_read_pinned(struct dts_inode *inode, u64 offset, u32 size,
			 struct dts_chunk_pin *pins, u32 cap, u32 *npins,
			 u32 *out_len);
int dts_file_write(struct dts_inode *inode, u64 offset, const u8 *data, u32 len);
int dts_file_write_mtime(struct dts_inode *inode, u64 offset, const u8 *data,
			 u32 len, u32 mtime_flags, u64 mtime_ns);
int dts_file_truncate(struct dts_inode *inode, u64 size);
u64 dts_inode_blocks(const struct dts_inode *inode);
void dts_inode_free_data(struct dts_inode *inode);

/* ---- snapshot core primitives (core.c; prd/kernel-snapshot.md §4.1) ----
 * All three require dtfs_srv.ns_lock held for writing and sleep (budget
 * admission, allocations); failures never leave a partial tree behind. */
struct dts_inode *dts_snap_copy_detached(struct dts_inode *src, u64 *n_inodes);
struct dts_inode *dts_snap_clone_into(struct dts_inode *src,
				      struct dts_inode *dst_dir,
				      const char *name, u32 len, u64 *n_inodes);
void dts_snap_destroy_tree(struct dts_inode *root);
/* Free `inode` now when nlink==0 and only the table reference remains,
 * deliberately skipping the zombie grace: snapshot trees are never reachable
 * by name, so overlay's reopen-by-ino grace does not apply. */
void dts_inode_free_if_unlinked(struct dts_inode *inode);

/* ---- snapshot registry / wire ops (dtfs_srv_snapshot.c) ---- */
int dts_snap_module_init(void);
void dts_snap_module_exit(void);
int dts_snap_create(u32 uid, u64 src_ino, const char *name, u32 len,
		    u8 *out, u32 *out_len);
int dts_snap_list(u64 cursor, u32 max_entries, u8 *out, u32 capacity,
		  u32 *out_len);
int dts_snap_delete(u32 uid, const char *name, u32 len, u8 *out, u32 *out_len);
int dts_snap_clone(u64 dst_dir_ino, const char *name, u32 len,
		   const char *target, u32 tlen, u8 *out, u32 *out_len);
/* M5 K1 export: next registry entry after *cursor (creation order), name
 * copied into @out.  Returns 0 on an entry, -ENOENT at the end. */
struct dts_snap_export {
	u64 seq;
	u64 root_ino;
	u64 created_ns;
	u64 inodes;
	u32 uid;
	u32 name_len;
	char name[256];
};
int dts_snap_export_next(u64 *cursor, struct dts_snap_export *out);

/* ---- dtfs_srv_state.c (A13 H2 state export/import) ----
 * Restore helpers: the importer has already validated the stream and holds
 * ns_lock for writing (unless noted).  Each returns 0 or -errno; the
 * importer rolls back through dts_state_drop_inode()/dts_mount_reclaim(). */
int dts_state_dirent_restore(struct dts_inode *dir, const char *name, u32 len,
			     u64 ino, u64 cookie);
int dts_state_zombie_restore(u64 ino, u32 ttl_ms);
int dts_state_handle_restore(u64 fh, u64 ino, u64 mount_id, u32 uid,
			     u32 open_flags, bool pin);
int dts_state_mount_restore(u64 mount_id, u32 uid, u64 claim_root,
			    u64 claim_epoch, u32 claim_flags, u32 granted_flags,
			    u32 owner_pid, u64 owner_pidns);
int dts_state_tombstone_restore(u64 mount_id, u32 ttl_ms);
/* Rollback: erase an imported inode that no handle/tree references any
 * more.  Caller holds ns_lock write and has dropped handles first. */
void dts_state_drop_inode(u64 ino);
/* Export-side: the age of a mount record (for the MOUNT record). */
unsigned long dts_state_mount_idle_ms(const struct dts_mount *mount);
/* Import rollback helpers (ns_lock write held / self-locking respectively). */
void dts_state_handle_drop(u64 fh);
void dts_state_tombstone_drop(u64 mount_id);
/* A13 H2 registry size (snapshot.c). */
u32 dts_snap_state_count(void);
/* A13 H2 state import: recreate one registry entry (self-locking). */
int dts_snap_state_import(u64 seq, u64 root_ino, u64 created_ns, u64 inodes,
			  u32 uid, const char *name, u32 len);

/* ---- proto.c ---- */
int dts_server_start(void);
int dts_server_start_ex(unsigned int port, const char *bind_addr);
void dts_server_stop(void);
/* A13 H3 handover transport helpers (proto.c). */
struct dts_conn;
struct dts_conn *dts_conn_adopt(struct socket *sock, u64 mount_id, u32 uid,
				bool authed, u32 caps_granted, bool mid_frame,
				u32 head_have, u32 payload_len,
				u32 payload_have, const u8 *head,
				const u8 *payload);
int dts_server_activate_adopted(void);
void dts_server_open_gate(void);
void dts_server_detach_all(void);

/* One connection's transferable environment at export time (parked, so
 * every cursor is frozen): the socket, the session metadata, and pointers
 * into the connection's own cursor buffers. */
struct dts_conn_env_snap {
	struct socket *sock;
	u64 mount_id;
	u32 uid;
	bool authed;
	u32 caps_granted;
	bool mid_frame;
	u32 head_have;
	u32 payload_len;
	u32 payload_have;
	const u8 *head;
	const u8 *payload;
};
int dts_conn_env_snapshot(struct dts_conn_env_snap *out, u32 max,
			  u32 *out_count, u32 *out_bytes);
/* A13 H10 per-epoch accounting (proto.c).  The active block and ring are
 * fetched by the slot engine (dtfs_srv_slot.c) through the minor-2 arbiter
 * upcalls; these helpers accumulate on them without any cross-module call
 * on the hot path.  With no block/ring attached (standalone module or an
 * arbiter built without sampling) they are cheap no-ops. */
void dts_epoch_inflight_begin(void);
void dts_epoch_inflight_end(void);
void dts_epoch_note_request(u16 opcode, u64 request_id, u64 mount_id, int err,
			    u64 dur_ns, u32 payload_len, u32 reply_len);
void dts_epoch_note_park(u64 wait_ns);
/* A13 H1 park gate (see the park_* fields in dtfs_srv_state).  park() stops
 * accepting and waits (bounded) until every live connection sits at a
 * request boundary or has parked mid-frame with its rx cursor preserved;
 * sockets are not shut down.  resume() wakes the parked threads and
 * restarts the accept thread.  Both serialize with start/stop. */
int dts_server_park(unsigned int timeout_ms);
void dts_server_resume(void);

/* ---- dtfs_srv_export.c (M5 K1, KEP v1) ----
 * Mutation notifiers.  mark() may be called with ns_lock held (every
 * namespace mutation path runs there): it only takes the exporter's own
 * spinlock.  tombstone() records an inode leaving the table so consumers
 * drop it; note_snapshot() flags the volatile-snapshot registry dirty. */
int dts_export_init(void);
void dts_export_exit(void);
/* Callers pass a live inode reference (every mutation site holds one);
 * the notifier takes only the exporter's own spinlock, so it is safe
 * under ns_lock and/or inode->lock (the documented lock order).  An inode
 * that has no number yet (a snapshot copy under construction) is ignored:
 * the creator re-marks it once the ino is assigned and it is in the table. */
void dts_export_mark(struct dts_inode *inode);
void dts_export_tombstone(u64 ino, u64 generation);
void dts_export_note_snapshot(void);
u64 dts_export_queue_depth(void);

static inline bool dts_bw_exempt_op(u16 op)
{
	return op == DTFS_AUTH || op == DTFS_STATFS || op == DTFS_HEARTBEAT ||
	       op == DTFS_ENDMOUNT || op == DTFS_CLAIM || op == DTFS_CAPS;
}
void dts_host_bw_pace_rx(size_t bytes, bool is_loopback);
void dts_host_bw_pace_tx(size_t bytes, bool is_loopback);
void dts_host_bw_pace_disk(size_t bytes);

#endif /* DTFS_SRV_H */
