// SPDX-License-Identifier: GPL-2.0-only
/*
 * DTFS kernel-side DTF1 service.
 *
 * One kthread accepts connections; each connection runs its own kthread and
 * serves one request at a time, exactly as the frozen control-channel
 * contract in kernel/WIRE.md requires.  Every opcode answers from kernel
 * state directly: no userspace relay is involved in the data or metadata
 * path.
 */
#include <linux/delay.h>
#include <linux/errno.h>
#include <linux/falloc.h>
#include <linux/fcntl.h>
#include <linux/fs.h>
#include <linux/in.h>
#include <linux/inet.h>
#include <linux/jiffies.h>
#include <linux/kernel.h>
#include <linux/kthread.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/net.h>
#include <linux/overflow.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/sort.h>
#include <linux/socket.h>
#include <linux/stat.h>
#include <linux/string.h>
#include <linux/tcp.h>
#include <linux/timekeeping.h>
#include <linux/xattr.h>
#include <linux/vmalloc.h>
#include <net/net_namespace.h>
#include <net/inet_sock.h>
#include <net/sock.h>
#include <net/tcp_states.h>
#include <asm/unaligned.h>

#include "dtfs_srv.h"
#include "dtfs_srv_usage.h"
#include "dtfs_srv_clone.h"
#include "dtfs_srv_tree.h"
#include "dtfs_srv_snapshot.h"
#include "dtfs_wire_bounds.h"

/* D1: per-opcode error counts (outside struct dtfs_srv_stats -- see the
 * extern comment in dtfs_srv.h). */
atomic64_t dts_opcode_err[DTFS_OPCODE_MAX + 1];

/* D1 收尾：opcode×errno 骨架（WRITE/WRITE_BATCH/META_BATCH/CLONE ×
 * EBUSY/ENOMEM/EIO/EACCES/OTHER）。行序与 class 序见 dtfs_srv.h /
 * dtfs_srv_control.h 的注释；索引换算集中在 dts_op_errno_count()。 */
atomic64_t dts_op_errno[DTS_OP_ERRNO_OPS][DTS_OP_ERRNO_CLASSES];

static void dts_op_errno_count(u16 opcode, int err)
{
	int op, cls;

	switch (opcode) {
	case DTFS_WRITE:
		op = 0;
		break;
	case DTFS_WRITE_BATCH:
		op = 1;
		break;
	case DTFS_META_BATCH:
		op = 2;
		break;
	case DTFS_CLONE:
		op = 3;
		break;
	default:
		return;
	}
	switch (err) {
	case -EBUSY:
		cls = 0;
		break;
	case -ENOMEM:
		cls = 1;
		break;
	case -EIO:
		cls = 2;
		break;
	case -EACCES:
		cls = 3;
		break;
	default:
		cls = 4;
		break;
	}
	atomic64_inc(&dts_op_errno[op][cls]);
}

/* ---------------- mount prefetch (DTFS_MOUNT_PREFETCH=44) ----------------
 * Session-scoped cursor walk over the namespace, wire-identical to the Rust
 * server (crates/server/src/prefetch.rs::native_execute): bounded directory
 * records in BFS order from the requested root, one whole record per
 * directory never split across frames, then hot-file metadata tuples.
 * Advisory by contract -- the client treats any error as "skip prefetch".
 *
 * Cursors live in a SERVER-GLOBAL registry bound to (mount_id, uid): the
 * kernel client multiplexes one mount session over a rotating pool of TCP
 * connections (dtfs_begin() per chunk), so per-connection state would break
 * every multi-chunk walk (independent review #2, 2026-11-17).  The registry
 * mirrors the Rust golden: at most DTS_PF_MAX_CURSORS live walks, idle TTL
 * swept on every prefetch request, the oldest walk evicted at the cap.
 */
#define DTS_PF_MAX_CURSORS	64U
#define DTS_PF_IDLE_MS		60000UL
#define DTS_PF_REQ_BYTES	48U
/* Bounded dedup-set probe: a full probe degrades the walk (mark truncated,
 * stop growing the frontier) instead of ever spinning (review #1). */
#define DTS_PF_PROBE		32U
/* One directory record never grows past this many serialized entry bytes;
 * excess entries mark the record truncated (clients must discard those). */
#define DTS_PF_DIR_MAX_BYTES	(512U << 10)
/* Budget estimate per entry mirrors the Rust golden's entry_wire_bytes
 * (name.len() + 96) so truncation decisions match the golden; the wire itself
 * serializes 64B stat + 2B length + name (66 + name). */
#define DTS_PF_ENTRY_OVERHEAD	96U

struct dts_prefetch_budget {
	u32 max_dirs;
	u32 max_entries;
	u32 frame_bytes;
	u32 max_files;
	u32 min_recent_reads;
	u64 max_meta_bytes;
	u64 max_blob_bytes;
	u64 max_file_bytes;
};

struct dts_pf_hot {
	u64 ino;
	u32 recent;
};

struct dts_prefetch_cursor {
	struct list_head node;	/* registry link while idle between chunks */
	u64 id;
	u64 mount_id;		/* session binding: never hand one mount's walk
				 * to another mount or identity (ESTALE + burn) */
	u32 uid;
	u64 root;
	unsigned long last_used;
	bool want_hot;		/* fixed at creation, like the Rust cursor */
	bool dirs_done;
	bool truncated;
	bool seen_full;		/* dedup probe exhausted: frontier stops growing */
	/* BFS frontier of directories (ring) and a bounded-probe dedup set;
	 * both sized from the clamped directory budget at creation. */
	u64 *queue;
	u64 *seen;
	u32 qhead, qtail, qcap;
	u32 seen_mask;
	u32 dirs_sent;
	u64 entries_total;
	u64 meta_bytes;
	u64 stat_dirs;
	u64 stat_entries;
	/* Hot-file phase: candidates picked once when the directory phase
	 * finishes, then emitted across chunks within the blob budgets. */
	struct dts_pf_hot *hot;
	u32 hot_len;
	u32 hot_idx;
	u32 blob_files;
	u64 blob_bytes;
};

/* A13 H1 park-before-recv receive cursor.  A frame is assembled into two
 * pieces (the 56-byte request header and the payload buffer); the cursor
 * records how much of each has been copied out of the socket, so a park in
 * the middle of a frame pauses the read without losing or duplicating a
 * byte, and a resume continues exactly where it stopped. */
struct dts_rx_cursor {
	/* A13 H3: the header bytes live here (8-byte aligned, the request
	 * struct is cast onto this buffer), so a parked half-frame is part
	 * of the connection state and can be handed to a successor slot
	 * without depending on any thread's stack/heap. */
	u8 head[sizeof(struct dtfs_request)] __aligned(8);
	u32 head_have;
	u32 payload_len;
	u32 payload_have;
	bool mid_frame;
};

/* Named connection-close causes (stability-first investigation support):
 * every server-initiated close records why before dts_conn_release() logs
 * it once, so a failed window names its cause instead of showing a silent
 * peer EOF. */
enum dts_conn_close_reason {
	DTS_CONN_CLOSE_ACTIVE = 0,	/* still running */
	DTS_CONN_CLOSE_PEER_EOF,	/* recv consumed FIN/RST (0 bytes) */
	DTS_CONN_CLOSE_RECV_ERR,	/* recvmsg() error */
	DTS_CONN_CLOSE_AUTH_TIMEOUT,
	DTS_CONN_CLOSE_BAD_FRAME,
	DTS_CONN_CLOSE_SERVE_ERR,	/* dts_dispatch() returned an error */
	DTS_CONN_CLOSE_PARK,		/* park/stop/detach/teardown */
	DTS_CONN_CLOSE_REJECT_LIMIT,	/* accept rejected: conn_limit */
	DTS_CONN_CLOSE_REJECT_ALLOC,	/* accept rejected: allocation */
	DTS_CONN_CLOSE_THREAD_ERR,	/* connection thread failed to start */
};

static const char *const dts_conn_close_names[] = {
	"active", "peer-eof", "recv-err", "auth-timeout", "bad-frame",
	"serve-err", "park", "reject-limit", "reject-alloc", "thread-err",
};

/* Who asked for the close: the connection's own loop (peer EOF, error,
 * dispatch failure) or a server-side shutdown sweep.  A sweep-initiated
 * shutdown still surfaces to the loop as a peer EOF, so without this the
 * two are indistinguishable in the census. */
enum dts_conn_close_init {
	DTS_CONN_INIT_LOOP = 0,
	DTS_CONN_INIT_MOUNT_DROP,	/* dts_conns_drop_mount (lease/ENDMOUNT) */
	DTS_CONN_INIT_DROP_ALL,		/* dts_drop_conns (test hooks) */
	DTS_CONN_INIT_SERVER_STOP,	/* dts_server_stop teardown */
};

static const char *const dts_conn_close_inits[] = {
	"loop", "mount-drop", "drop-all", "server-stop",
};

struct dts_conn {
	struct list_head node;
	struct socket *sock;
	struct task_struct *task;
	u64 mount_id;
	u32 uid;
	bool authed;
	/* W2: capability bits this connection's CAPS(34) exchange granted.
	 * The inbound frame gate only admits >1 MiB write frames on a
	 * connection that negotiated DTFS_CAP_WRITE_FRAME_4M here. */
	u32 caps_granted;
	u8 *buffer;
	u32 buffer_len;
	/* Named close cause (see enum dts_conn_close_reason) + the last frame
	 * the loop had in hand when it broke. */
	u8 close_reason;
	u8 close_init;
	int close_errno;
	u16 last_opcode;
	u32 last_plen;
	/* A13 H1: one module reference per live connection (rmmod -> EBUSY)
	 * and the abortable-receive cursor. */
	bool pinned;
	/* A13 H3: retired owner handed this socket to a successor slot;
	 * release must not shut it down or close it (detach-only). */
	bool detached;
	/* Rank 11 (A10): payload pins for the zero-copy READ reply currently
	 * being built/sent.  One request is processed at a time per
	 * connection, so the pin table lives here (heap) instead of on the
	 * dispatch stack. */
	struct dts_chunk_pin reply_pins[DTS_REPLY_MAX_PINS];
	u32 reply_npins;
	/* B12: an accepted connection that never authenticates has no mount
	 * record to reclaim it; without a deadline a vanished peer would pin
	 * the module forever.  Cleared from the checks once authed. */
	unsigned long auth_deadline;
	struct dts_rx_cursor rx;
};

struct dts_reply {
	const void *data;
	u32 len;
};

/* A10 Rank 11: server READ replies reference pinned chunk memory directly
 * (zero-copy send).  0 = legacy arm: every reply is copied into conn->buffer
 * (the A/B census knob; both arms are functionally identical). */
static bool dts_param_reply_zerocopy = true;
module_param_named(reply_zerocopy, dts_param_reply_zerocopy, bool, 0644);
MODULE_PARM_DESC(reply_zerocopy,
		 "A10 Rank 11: READ replies send pinned chunk memory directly (0 = legacy copy A/B arm)");

/* Connection-kthread priority knob (A23 single-op RTT study).  Defaults to
 * off.  conn_nice raises the connection kthreads' scheduling priority:
 * kernel threads run only while woken, so the boost shortens wakeup-to-run
 * latency under CPU contention without changing what the thread does.  It
 * stays off by default because a boosted priority on a hammered connection
 * can starve userspace on small nodes, and it is writable so a benchmark can
 * A/B it across reconnects in one boot.  SCHED_FIFO is deliberately not an
 * option: a FIFO kthread is one scheduler bug away from a hard lockup. */
static int dts_conn_nice;
module_param_named(conn_nice, dts_conn_nice, int, 0644);
MODULE_PARM_DESC(conn_nice,
		 "nice value set on connection kthreads at start (-20..19, 0 = default)");

/* Capacity advertised by STATFS.  User ruling 2026-11-16: DTFS is a
 * distributed filesystem and must not constrain the client's view of free
 * space — df /work defaults to 1024 TiB.  The real admission budget stays
 * max_bytes; running out of it is expressed as bounded waiting/EBUSY
 * (chunk_wait_ms), never as client-visible capacity.  used stays truthful so
 * monitoring can still reconcile df against the store. */
static unsigned long long dts_param_statfs_bytes = 1ULL << 50; /* 1024 TiB */
module_param_named(statfs_bytes, dts_param_statfs_bytes, ullong, 0644);
MODULE_PARM_DESC(statfs_bytes,
		 "STATFS-advertised capacity in bytes (default 1 PiB = 1024 TiB; the real budget is max_bytes)");

/* ---------------- transport ---------------- */

/* Frame receive is dts_recv_abortable() (A13 H1): a MSG_WAITALL receive
 * hides partial-frame progress inside the kernel, which would make "the
 * next frame's first byte has not been read" impossible to prove; the
 * chunked path keeps the byte cursor explicit for the park gate. */

static inline bool dts_conn_is_loopback(struct dts_conn *conn)
{
	if (!conn || !conn->sock || !conn->sock->sk)
		return true;
	return ipv4_is_loopback(inet_sk(conn->sock->sk)->inet_daddr);
}

static int dts_send_frame(struct dts_conn *conn, u16 opcode, u64 request_id,
			  int err, const void *data, u32 len)
{
	struct dtfs_response resp;
	struct kvec vec[2];
	struct msghdr msg = { };
	int ret;

	if (!err && len && !dts_bw_exempt_op(opcode))
		dts_host_bw_pace_tx(sizeof(resp) + len,
				    dts_conn_is_loopback(conn));

	memset(&resp, 0, sizeof(resp));
	resp.magic = cpu_to_be32(DTFS_MAGIC);
	resp.version = cpu_to_be16(DTFS_VERSION);
	resp.opcode = cpu_to_be16(opcode);
	resp.request_id = cpu_to_be64(request_id);
	resp.error = cpu_to_be32(err < 0 ? -err : err);
	resp.payload_len = cpu_to_be32(err ? 0 : len);

	vec[0].iov_base = &resp;
	vec[0].iov_len = sizeof(resp);
	vec[1].iov_base = (void *)data;
	vec[1].iov_len = (err || !len) ? 0 : len;
	ret = kernel_sendmsg(conn->sock, &msg, vec, (err || !len) ? 1 : 2,
			     sizeof(resp) + (err ? 0 : len));
	if (ret > 0)
		atomic64_add(ret, &dtfs_srv.stats.wire_tx_bytes);
	if (ret != (int)(sizeof(resp) + (err ? 0 : len))) {
		pr_warn_ratelimited("dtfs_srv: conn send failed op=%u reply_len=%u sent=%d errno=%d\n",
				    opcode, len, ret, ret < 0 ? -ret : 0);
		return -EIO;
	}
	return 0;
}

/* Rank 11: send a reply whose payload is either the connection buffer
 * (copy path) or a chain of pinned chunk-memory segments (direct path).  The
 * payload pins are released after kernel_sendmsg() returns -- the bytes are
 * in the socket buffers at that point, and the pinned chunk references kept
 * them immutable until here.  On error the pins are still released. */
#define DTS_REPLY_MAX_VECS (2 + DTS_REPLY_MAX_PINS)
/* noinline: the iovec chain (up to 2 + DTS_REPLY_MAX_PINS entries) must stay
 * in this function's frame, not inflate the dispatch caller's. */
static noinline int dts_send_reply(struct dts_conn *conn, u16 opcode,
				   u64 request_id, int err,
				   struct dts_reply *rp)
{
	struct dtfs_response resp;
	struct kvec vec[DTS_REPLY_MAX_VECS];
	struct msghdr msg = { };
	u32 i, nvec = 1;
	int ret;

	memset(&resp, 0, sizeof(resp));
	resp.magic = cpu_to_be32(DTFS_MAGIC);
	resp.version = cpu_to_be16(DTFS_VERSION);
	resp.opcode = cpu_to_be16(opcode);
	resp.request_id = cpu_to_be64(request_id);
	resp.error = cpu_to_be32(err < 0 ? -err : err);
	resp.payload_len = cpu_to_be32(err ? 0 : rp->len);

	vec[0].iov_base = &resp;
	vec[0].iov_len = sizeof(resp);
	if (!err && rp->len && !dts_bw_exempt_op(opcode))
		dts_host_bw_pace_tx(sizeof(resp) + rp->len,
				    dts_conn_is_loopback(conn));
	if (!err) {
		if (rp->data && rp->len) {
			vec[nvec].iov_base = (void *)rp->data;
			vec[nvec].iov_len = rp->len;
			nvec++;
		}
		for (i = 0; i < conn->reply_npins; i++) {
			vec[nvec].iov_base = (void *)conn->reply_pins[i].ptr;
			vec[nvec].iov_len = conn->reply_pins[i].len;
			nvec++;
		}
	}
	ret = kernel_sendmsg(conn->sock, &msg, vec, nvec,
			     sizeof(resp) + (err ? 0 : rp->len));
	if (ret > 0)
		atomic64_add(ret, &dtfs_srv.stats.wire_tx_bytes);
	for (i = 0; i < conn->reply_npins; i++)
		dts_chunk_unpin_mem(&conn->reply_pins[i]);
	conn->reply_npins = 0;
	if (ret != (int)(sizeof(resp) + (err ? 0 : rp->len)))
		return -EIO;
	return 0;
}

/* ---------------- inode helpers ---------------- */

static struct dts_inode *dts_lookup_ino(u64 ino)
{
	struct dts_inode *inode;

	if (!ino)
		return ERR_PTR(-EINVAL);
	inode = dts_inode_get(ino);
	return inode ? inode : ERR_PTR(-ENOENT);
}

/* dts_put() / dts_put2() are provided by dtfs_srv_core.c so all subsystems
 * share the same reap-aware ns_lock fast path. */

/* Look up an inode plus the handle on it; the handle must belong to this
 * mount and (when ino is non-zero) point at the same inode.  On success the
 * returned inode carries the handle's transient reference. */
static int dts_open_handle(u64 ino, u64 fh, u64 mount_id, struct dts_inode **out,
			   u32 *open_flags)
{
	int ret;

	/* Rank 9 (A10): the handle owns a reference on its inode, so a matching
	 * non-zero ino needs no separate table lookup.  The historical lookup
	 * only distinguished ENOENT (unknown ino) from EBADF (bad/mismatched
	 * fh); on a failed acquire fall back to it so the errno shape is
	 * unchanged.  ino==0 keeps the lookup-first validation (EINVAL). */
	if (ino) {
		ret = dts_handle_acquire(fh, ino, mount_id, out, open_flags);
		if (!ret) {
			atomic64_inc(&dtfs_srv.stats.handle_fast);
			return 0;
		}
		if (ret != -EBADF)
			return ret;
		{
			struct dts_inode *inode = dts_lookup_ino(ino);

			if (IS_ERR(inode))
				return PTR_ERR(inode);
			dts_put(inode);
		}
		return ret;
	}
	{
		struct dts_inode *inode = dts_lookup_ino(ino);

		if (IS_ERR(inode))
			return PTR_ERR(inode);
		ret = dts_handle_acquire(fh, ino, mount_id, out, open_flags);
		dts_put(inode);
		return ret;
	}
}

static void dts_stat_locked(struct dtfs_stat *stat, struct dts_inode *inode)
{
	mutex_lock(&inode->lock);
	dts_stat_fill(stat, inode);
	mutex_unlock(&inode->lock);
}

/* ---------------- opcode handlers ---------------- */

static int dts_op_auth(struct dts_conn *conn, const struct dtfs_request *req,
		       const u8 *payload, u8 *small, struct dts_reply *rp)
{
	struct dts_mount *mount;
	struct dts_inode *root;
	u64 mount_id = be64_to_cpu(req->ino);
	u32 plen = be32_to_cpu(req->payload_len);

	if (conn->authed)
		return -EINVAL;
	if (!mount_id || plen > DTFS_MAX_TOKEN)
		return -EINVAL;
	if (dts_param_auth_token && dts_param_auth_token[0]) {
		u32 token_len = strlen(dts_param_auth_token);

		if (plen != token_len || memcmp(payload, dts_param_auth_token, plen)) {
			atomic64_inc(&dtfs_srv.stats.auth_fail);
			return -EACCES;
		}
	} else if (!plen) {
		atomic64_inc(&dtfs_srv.stats.auth_fail);
		return -EACCES;
	}

	/* QA-001 B13-C3: the header size slot carries the mounting client's
	 * uid (init_user_ns; 0 = root/unknown).  Every pre-2026-11-18 client
	 * sends 0, so the historical conn->uid = 0 (root) identity is the
	 * default; a real uid only narrows what per-uid decisions may emit
	 * (mount-prefetch directory authorization) or own (snapshot delete). */
	{
		u64 uid = be64_to_cpu(req->size);

		conn->uid = uid > U32_MAX ? U32_MAX : (u32)uid;
	}
	mount = dts_mount_get(mount_id, conn->uid);
	if (IS_ERR(mount)) {
		atomic64_inc(&dtfs_srv.stats.auth_fail);
		return PTR_ERR(mount);
	}
	/* D9 可观测性：AUTH 头的 offset/flags 原本未用，新客户端填入挂载
	 * owner 的 active pidns 号与 tgid；老客户端发 0 表示未知。
	 * L3：只有新挂载（尚未记录 owner）接受载荷；已有记录的重连（客户端
	 * 每个新连接都会重发 AUTH，典型如 kworker 写回/心跳重连）保留最初
	 * 记录的 owner（可显式忽略 kworker 上下文带来的不同身份），并计入
	 * owner_keeps/owner_conflicts。 */
	{
		u32 owner_pid = be32_to_cpu(req->flags);
		u64 owner_pidns = be64_to_cpu(req->offset);
		bool conflict = false;

		if (owner_pid || owner_pidns) {
			if (dts_mount_set_owner(mount_id, owner_pid, owner_pidns,
						&conflict))
				atomic64_inc(&dtfs_srv.stats.owner_keeps);
			if (conflict)
				atomic64_inc(&dtfs_srv.stats.owner_conflicts);
		}
	}
	root = dts_lookup_ino(dtfs_srv.root_ino);
	if (IS_ERR(root))
		return PTR_ERR(root);
	conn->mount_id = mount_id;
	conn->authed = true;
	dts_stat_locked((struct dtfs_stat *)small, root);
	dts_put(root);
	rp->data = small;
	rp->len = sizeof(struct dtfs_stat);
	atomic64_inc(&dtfs_srv.stats.auth);
	return 0;
}

static int dts_op_getattr(struct dts_conn *conn, const struct dtfs_request *req,
			  const u8 *payload, u8 *small, struct dts_reply *rp)
{
	struct dts_inode *inode;
	u32 flags = be32_to_cpu(req->flags);
	u32 len = sizeof(struct dtfs_stat);

	/* flags: 0 = stat, 1 = stat + allocated blocks, DTFS_GETATTR_FLAG_GEN
	 * (2) = stat + be64 content generation (DTFS_CAP_DIGEST_VER, D01-C5:
	 * the client captures the version a digest hash covers). */
	if (flags > DTFS_GETATTR_FLAG_GEN)
		return -EINVAL;
	inode = dts_lookup_ino(be64_to_cpu(req->ino));
	if (IS_ERR(inode))
		return PTR_ERR(inode);
	mutex_lock(&inode->lock);
	if (flags == DTFS_GETATTR_FLAG_GEN) {
		int fret = dts_tree_flush_wbufs(inode);

		if (fret) {
			mutex_unlock(&inode->lock);
			dts_put(inode);
			return fret;
		}
	}
	dts_stat_fill((struct dtfs_stat *)small, inode);
	if (flags == 1) {
		__be64 blocks = cpu_to_be64(dts_inode_blocks(inode));

		memcpy(small + len, &blocks, sizeof(blocks));
		len += sizeof(blocks);
	} else if (flags == DTFS_GETATTR_FLAG_GEN) {
		__be64 gen = cpu_to_be64(inode->generation);

		memcpy(small + len, &gen, sizeof(gen));
		len += sizeof(gen);
	}
	mutex_unlock(&inode->lock);
	dts_put(inode);
	rp->data = small;
	rp->len = len;
	atomic64_inc(&dtfs_srv.stats.getattr);
	return 0;
}

static int dts_op_lookup(struct dts_conn *conn, const struct dtfs_request *req,
			 const u8 *payload, u8 *small, struct dts_reply *rp)
{
	struct dts_inode *parent, *child = NULL;
	struct dts_dirent *de;
	u32 len = be32_to_cpu(req->payload_len);
	int ret;

	ret = dts_name_valid(payload, len);
	if (ret)
		return ret;

	down_read(&dtfs_srv.ns_lock);
	parent = dts_inode_get_locked(be64_to_cpu(req->ino));
	if (parent) {
		if (parent->kind != DTS_KIND_DIR) {
			ret = -ENOTDIR;
		} else {
			de = dts_dirent_find(parent, payload, len);
			if (!de) {
				ret = -ENOENT;
			} else {
				child = dts_inode_get_locked(de->ino);
				ret = child ? 0 : -ENOENT;
			}
		}
	} else {
		ret = -ENOENT;
	}
	up_read(&dtfs_srv.ns_lock);
	if (ret) {
		dts_put(parent);
		return ret;
	}
	dts_stat_locked((struct dtfs_stat *)small, child);
	dts_put2(parent, child);
	rp->data = small;
	rp->len = sizeof(struct dtfs_stat);
	atomic64_inc(&dtfs_srv.stats.lookup);
	return 0;
}

/* LOOKUP_BATCH(40): coalesced name lookups.  Request = be32 count +
 * count x {be64 dir_ino, be32 name_len} followed by the concatenated name
 * bytes; reply = count x {be32 errno (0 = ok), stat}.  Per-item failures do
 * not abort the batch.  The request lives in conn->buffer and so does the
 * reply: copy the request first (same rule as META_BATCH). */
static int dts_op_lookup_batch(struct dts_conn *conn, const struct dtfs_request *req,
			       const u8 *payload, u8 *small, struct dts_reply *rp)
{
	u32 plen = be32_to_cpu(req->payload_len);
	u32 count, i, at = DTFS_BATCH_HEADER_BYTES, names_at;
	u8 *copy;
	int ret = 0;

	if (plen < DTFS_BATCH_HEADER_BYTES)
		return -EINVAL;
	count = get_unaligned_be32(payload);
	if (!count || count > DTFS_LOOKUP_BATCH_MAX)
		return -EINVAL;
	names_at = DTFS_BATCH_HEADER_BYTES + count * DTFS_LOOKUP_REC_BYTES;
	if (names_at > plen)
		return -EINVAL;
	{
		u32 total_names = 0;

		for (i = 0; i < count; i++) {
			u32 nlen = get_unaligned_be32(payload + at + 8);

			if (!nlen || nlen > NAME_MAX)
				return -EINVAL;
			total_names += nlen;
			at += DTFS_LOOKUP_REC_BYTES;
		}
		if (names_at + total_names != plen)
			return -EINVAL;
	}
	copy = kvmalloc(plen, GFP_KERNEL);
	if (!copy)
		return -ENOMEM;
	memcpy(copy, payload, plen);
	{
		u32 name_pos = names_at;

		at = DTFS_BATCH_HEADER_BYTES;
		for (i = 0; i < count; i++) {
			struct dts_inode *parent = NULL, *child = NULL;
			struct dts_dirent *de;
			u64 dir_ino = get_unaligned_be64(copy + at);
			u32 nlen = get_unaligned_be32(copy + at + 8);
			const u8 *name = copy + name_pos;
			struct dtfs_stat *st = (struct dtfs_stat *)(conn->buffer +
				i * DTFS_LOOKUP_REPLY_BYTES + 4);
			int err;

			at += DTFS_LOOKUP_REC_BYTES;
			name_pos += nlen;
			err = dts_name_valid(name, nlen);
			if (err)
				goto item_done;
			down_read(&dtfs_srv.ns_lock);
			parent = dts_inode_get_locked(dir_ino);
			if (parent) {
				if (parent->kind != DTS_KIND_DIR) {
					err = -ENOTDIR;
				} else {
					de = dts_dirent_find(parent, name, nlen);
					if (!de) {
						err = -ENOENT;
					} else {
						child = dts_inode_get_locked(de->ino);
						err = child ? 0 : -ENOENT;
					}
				}
			} else {
				err = -ENOENT;
			}
			up_read(&dtfs_srv.ns_lock);
			if (!err) {
				dts_stat_locked(st, child);
				atomic64_inc(&dtfs_srv.stats.lookup);
			}
			dts_put2(parent, child);
item_done:
			if (err)
				memset(st, 0, sizeof(*st));
			put_unaligned_be32(err ? -err : 0, conn->buffer +
					   i * DTFS_LOOKUP_REPLY_BYTES);
		}
	}
	kvfree(copy);
	atomic64_inc(&dtfs_srv.stats.lookup_batches);
	atomic64_add(count, &dtfs_srv.stats.lookup_batch_items);
	rp->data = conn->buffer;
	rp->len = count * DTFS_LOOKUP_REPLY_BYTES;
	return ret;
}

/* LOOKUP_OPEN(36): LOOKUP(3)+OPEN(7) in one round trip.  The name lookup runs
 * under the namespace read lock exactly like dts_op_lookup; the handle is
 * then created after the lock is dropped, keeping OPEN(7)'s locking order
 * (handle_lock is only taken inside dts_handle_open).  Request fh is unused:
 * there is no dup-handle semantics on this op. */
static int dts_op_lookup_open(struct dts_conn *conn,
			      const struct dtfs_request *req,
			      const u8 *payload, u8 *small,
			      struct dts_reply *rp)
{
	struct dts_inode *parent, *child = NULL;
	struct dts_dirent *de;
	struct dts_handle *handle;
	u32 len = be32_to_cpu(req->payload_len);
	__be64 fh;
	int ret;

	ret = dts_name_valid(payload, len);
	if (ret)
		return ret;

	down_read(&dtfs_srv.ns_lock);
	parent = dts_inode_get_locked(be64_to_cpu(req->ino));
	if (parent) {
		if (parent->kind != DTS_KIND_DIR) {
			ret = -ENOTDIR;
		} else {
			de = dts_dirent_find(parent, payload, len);
			if (!de) {
				ret = -ENOENT;
			} else {
				child = dts_inode_get_locked(de->ino);
				ret = child ? 0 : -ENOENT;
			}
		}
	} else {
		ret = -ENOENT;
	}
	up_read(&dtfs_srv.ns_lock);
	if (ret) {
		dts_put(parent);
		return ret;
	}

	handle = dts_handle_open(child, conn->mount_id, conn->uid,
				 be32_to_cpu(req->flags), 0, false);
	if (IS_ERR(handle)) {
		ret = PTR_ERR(handle);
		dts_put2(parent, child);
		return ret;
	}
	dts_stat_locked((struct dtfs_stat *)small, child);
	fh = cpu_to_be64(handle->fh);
	memcpy(small + sizeof(struct dtfs_stat), &fh, sizeof(fh));
	dts_put2(parent, child);
	rp->data = small;
	rp->len = sizeof(struct dtfs_stat) + sizeof(fh);
	atomic64_inc(&dtfs_srv.stats.lookup_open);
	return 0;
}

static u32 dts_mknod_kind(u32 mode)
{
	switch (mode & S_IFMT) {
	case S_IFREG:
		return DTS_KIND_REG;
	case S_IFIFO:
		return DTS_KIND_FIFO;
	case S_IFSOCK:
		return DTS_KIND_SOCK;
	case S_IFCHR:
		return DTS_KIND_CHR;
	case S_IFBLK:
		return DTS_KIND_BLK;
	default:
		return 0;
	}
}

/* ---------------- MOUNT_PREFETCH(44) cursor machinery ---------------- */

static struct {
	struct mutex lock;
	struct list_head cursors;
	u32 count;
	u64 next_id;
} dts_pf_reg = {
	.lock = __MUTEX_INITIALIZER(dts_pf_reg.lock),
	.cursors = LIST_HEAD_INIT(dts_pf_reg.cursors),
};

static void dts_pf_cursor_free(struct dts_prefetch_cursor *c)
{
	kvfree(c->queue);
	kvfree(c->seen);
	kvfree(c->hot);
	kfree(c);
}

unsigned int dts_pf_cursors_live(void)
{
	unsigned int live;

	mutex_lock(&dts_pf_reg.lock);
	live = dts_pf_reg.count;
	mutex_unlock(&dts_pf_reg.lock);
	return live;
}

/* Drain every live walk: server stop/module exit must not leak registry
 * state (round-2 review #3). */
static void dts_pf_registry_drain(void)
{
	struct dts_prefetch_cursor *c, *tmp;

	mutex_lock(&dts_pf_reg.lock);
	list_for_each_entry_safe(c, tmp, &dts_pf_reg.cursors, node) {
		list_del(&c->node);
		dts_pf_cursor_free(c);
	}
	dts_pf_reg.count = 0;
	mutex_unlock(&dts_pf_reg.lock);
}

/* Idle expiry: every prefetch request sweeps the registry, so an abandoned
 * walk never outlives the TTL regardless of which connection asked next. */
static void dts_pf_sweep_locked(unsigned long now)
{
	struct dts_prefetch_cursor *c, *tmp;

	list_for_each_entry_safe(c, tmp, &dts_pf_reg.cursors, node) {
		if (time_after(now, c->last_used + msecs_to_jiffies(DTS_PF_IDLE_MS))) {
			list_del(&c->node);
			dts_pf_reg.count--;
			dts_pf_cursor_free(c);
		}
	}
}

/* Directory budget mirror of the Rust server's Budget::resolve() defaults and
 * caps (`prefetch::Budget`), including the 1 MiB frame ceiling (review #6). */
static u64 dts_pf_pick(u64 requested, u64 dflt, u64 cap)
{
	u64 v = requested ? requested : dflt;

	return v < cap ? v : cap;
}

static void dts_pf_parse_budget(const u8 *q, struct dts_prefetch_budget *b)
{
	b->max_dirs = (u32)dts_pf_pick(get_unaligned_be32(q + 12), 64ULL, 4096ULL);
	b->max_entries = (u32)dts_pf_pick(get_unaligned_be32(q + 16),
					  65536ULL, 1048576ULL);
	b->max_meta_bytes = dts_pf_pick(get_unaligned_be32(q + 20),
					4ULL << 20, 64ULL << 20);
	b->frame_bytes = (u32)max_t(u64,
				    dts_pf_pick(get_unaligned_be32(q + 24),
						256ULL << 10, 1ULL << 20),
				    4096ULL);
	/* max_blob_bytes == 0 is an explicit "metadata only" request. */
	b->max_blob_bytes = min_t(u64, get_unaligned_be64(q + 40), 256ULL << 20);
	b->max_files = b->max_blob_bytes ?
		(u32)dts_pf_pick(get_unaligned_be32(q + 28), 128ULL, 1024ULL) : 0;
	b->max_file_bytes = dts_pf_pick(get_unaligned_be32(q + 32),
					4ULL << 20, 16ULL << 20);
	b->min_recent_reads = (u32)max_t(u64,
					 dts_pf_pick(get_unaligned_be32(q + 36),
						     2ULL, U32_MAX),
					 1ULL);
}

/* Bounded-probe dedup insert.  Returns 1 on insert, 0 when already present,
 * -1 when the probe window is exhausted (the caller stops growing the walk
 * instead of spinning: review #1). */
static int dts_pf_seen_insert(struct dts_prefetch_cursor *c, u64 ino)
{
	u64 mix = ino * 0x9E3779B97F4A7C15ULL;
	u32 mask = c->seen_mask;
	u32 i = (u32)(mix >> 40) & mask;
	u32 probe;

	for (probe = 0; probe < DTS_PF_PROBE; probe++, i = (i + 1) & mask) {
		if (c->seen[i] == ino)
			return 0;
		if (!c->seen[i]) {
			c->seen[i] = ino;
			return 1;
		}
	}
	return -1;
}

/* Create a cursor under the registry lock; the oldest walk is evicted when
 * the concurrent cap is reached (Rust golden: `cursor_sessions`). */
static struct dts_prefetch_cursor *dts_pf_alloc_locked(struct dts_conn *conn,
						       u64 root, bool want_hot,
						       const struct dts_prefetch_budget *b,
						       unsigned long now)
{
	struct dts_prefetch_cursor *c, *victim;
	u32 cap, slots;

	dts_pf_sweep_locked(now);
	while (dts_pf_reg.count >= DTS_PF_MAX_CURSORS &&
	       !list_empty(&dts_pf_reg.cursors)) {
		victim = list_first_entry(&dts_pf_reg.cursors,
					  struct dts_prefetch_cursor, node);
		list_for_each_entry(c, &dts_pf_reg.cursors, node)
			if (time_before(c->last_used, victim->last_used))
				victim = c;
		list_del(&victim->node);
		dts_pf_reg.count--;
		dts_pf_cursor_free(victim);
	}
	c = kzalloc(sizeof(*c), GFP_KERNEL);
	if (!c)
		return NULL;
	cap = max_t(u32, b->max_dirs, 8U);
	for (slots = 16; slots < cap * 2; slots <<= 1)
		;
	c->queue = kvzalloc(array_size(cap, sizeof(u64)), GFP_KERNEL);
	c->seen = kvzalloc(array_size(slots, sizeof(u64)), GFP_KERNEL);
	if (!c->queue || !c->seen) {
		kvfree(c->queue);
		kvfree(c->seen);
		kfree(c);
		return NULL;
	}
	c->id = ++dts_pf_reg.next_id;
	if (!c->id)	/* 0 marks "walk finished" on the wire */
		c->id = ++dts_pf_reg.next_id;
	c->mount_id = conn->mount_id;
	c->uid = conn->uid;
	c->root = root;
	c->want_hot = want_hot;
	c->qcap = cap;
	c->seen_mask = slots - 1;
	c->last_used = now;
	c->queue[c->qtail++ % c->qcap] = root;
	if (dts_pf_seen_insert(c, root) < 0)
		c->seen_full = true;
	/* count mirrors the LISTED (between-chunk) cursors only, like the
	 * golden's map.len(): a fresh cursor enters the registry with its first
	 * chunk end (round-3 review #1). */
	return c;
}

/* Resume a walk: it leaves the registry while the chunk is built, so a
 * concurrent duplicate resume gets EINVAL exactly like the golden.  A
 * session mismatch burns the walk (ESTALE). */
static struct dts_prefetch_cursor *dts_pf_take_locked(struct dts_conn *conn,
						      u64 id, unsigned long now)
{
	struct dts_prefetch_cursor *c;

	dts_pf_sweep_locked(now);
	list_for_each_entry(c, &dts_pf_reg.cursors, node)
		if (c->id == id)
			goto found;
	return ERR_PTR(-EINVAL);
found:
	list_del(&c->node);
	/* The registry count must mirror the list exactly; a mismatch here is
	 * a structural bug (round-2 review #1 caught a missing re-insert ++). */
	if (WARN_ON_ONCE(!dts_pf_reg.count))
		dts_pf_reg.count = 0;
	else
		dts_pf_reg.count--;
	if (c->mount_id != conn->mount_id || c->uid != conn->uid) {
		dts_pf_cursor_free(c);
		return ERR_PTR(-ESTALE);
	}
	return c;
}

/* QA-001 B13-C3: may a prefetch walk whose connection identity is @uid list
 * @dir and stat its children?  The DTF1 connection identity carries a single
 * uid (AUTH header size slot), so this is the owner-or-other subset of
 * generic_permission(): owner bits when the uid owns the inode, otherwise the
 * other bits.  Group bits are deliberately ignored -- screening a group
 * member's supplementary groups is impossible here, and dropping the group
 * allowance can only under-prefetch, never hand out a record the VFS would
 * deny.  uid 0 (root, and every client that predates the uid slot) bypasses,
 * preserving the historical conn->uid = 0 behaviour.  A directory needs read
 * (list) plus execute (stat children).  A denied directory is skipped whole
 * in the walk (no record, no BFS growth), so its subtree is pruned and no
 * partial listing ever claims to be complete. */
static bool dts_pf_uid_may_walk(u32 uid, const struct dts_inode *dir)
{
	u32 bits;

	if (!uid)
		return true;
	bits = uid == dir->uid ? (dir->mode >> 6) & 7 : dir->mode & 7;
	return (bits & 5) == 5;
}

/* Append one directory record (16-byte header + entries) at @at.  Budget
 * checks use the golden's name+96 estimate; the wire carries stat+len+name.
 * The caller guarantees at + 16 <= DTS_PAYLOAD_MAX - 4 (room reserved for the
 * trailing n_hot count), and entries stop before DTS_PAYLOAD_MAX - 4 so the
 * record header write below can never cross the frame end (C2). */
static u32 dts_pf_emit_dir(struct dts_prefetch_cursor *c, u64 dir_ino,
			   u8 *buf, u32 at, struct dts_inode *dir,
			   const struct dts_prefetch_budget *b,
			   u32 *count_out, u64 *bytes_out, bool *trunc_out)
{
	struct dts_dirent *de;
	u32 rec_at = at, count = 0;
	bool trunc = false;

	at += 16;
	list_for_each_entry(de, &dir->u.dir.entries, node) {
		struct dts_inode *child;
		u64 wire = de->len + DTS_PF_ENTRY_OVERHEAD;
		u64 written = at - (rec_at + 16);	/* real serialized bytes */
		u32 need = sizeof(struct dtfs_stat) + 2 + de->len;

		/* Same accounting as the golden: real serialized bytes so far plus
		 * the name+96 estimate for the entry under consideration. */
		if (c->entries_total + count >= b->max_entries ||
		    c->meta_bytes + written + wire > b->max_meta_bytes ||
		    written + wire > DTS_PF_DIR_MAX_BYTES ||
		    at + need > DTS_PAYLOAD_MAX - 4) {
			trunc = true;
			break;
		}
		child = dts_inode_get_locked(de->ino);
		if (child) {
			int seen;

			mutex_lock(&child->lock);
			dts_stat_fill((struct dtfs_stat *)(buf + at), child);
			mutex_unlock(&child->lock);
			if (child->kind == DTS_KIND_DIR &&
			    dts_pf_uid_may_walk(c->uid, child) &&
			    c->qtail - c->qhead < c->qcap && !c->seen_full) {
				seen = dts_pf_seen_insert(c, child->ino);
				if (seen > 0)
					c->queue[c->qtail++ % c->qcap] = child->ino;
				else if (seen < 0)
					c->seen_full = true;
			}
			refcount_dec(&child->refs);
		} else {
			/* READDIR zero-fills the stat of an entry whose inode
			 * vanished; do the same (review #4: buffer residue). */
			memset(buf + at, 0, sizeof(struct dtfs_stat));
		}
		put_unaligned_be16(de->len, buf + at + sizeof(struct dtfs_stat));
		memcpy(buf + at + sizeof(struct dtfs_stat) + 2, de->name, de->len);
		at += need;
		count++;
	}
	put_unaligned_be64(dir_ino, buf + rec_at);
	put_unaligned_be32(trunc ? 1U : 0U, buf + rec_at + 8);
	put_unaligned_be32(count, buf + rec_at + 12);
	*count_out = count;
	*bytes_out = at - (rec_at + 16);	/* serialized record bytes */
	*trunc_out = trunc;
	return at;
}

/* ---------------- hot-file recent-read sketch ----------------
 * Bounded approximate counter mirroring the Rust server's HotCounts
 * (crates/core/src/hot.rs, PF-2/PF-3): one counted read per file per MINUTE,
 * "recent" = current 600 s epoch's count plus the previous epoch's
 * (the Rust `hot.epoch_ms` default).  A fixed open-addressing table keeps the
 * READ fast path to a single cacheline touch when the file is already counted
 * this minute; updates take a short spinlock.  Slot pressure drops samples
 * (approximation is the contract).
 */
#define DTS_HOT_SLOTS	65536U
#define DTS_HOT_MASK	(DTS_HOT_SLOTS - 1)
#define DTS_HOT_PROBE	16U
#define DTS_HOT_EPOCH_S	600U

struct dts_hot_slot {
	u64 ino;	/* 0 marks an empty slot; never a valid inode */
	u32 last_min;	/* minute index of the last counted read (dedup) */
	u32 epoch;	/* epoch index of `reads` */
	u32 reads;
	u32 prev_epoch;	/* epoch index of `prev` */
	u32 prev;
};

static struct dts_hot_slot *dts_hot_table;
static DEFINE_SPINLOCK(dts_hot_lock);

static int dts_hot_start(void)
{
	struct dts_hot_slot *t;

	if (READ_ONCE(dts_hot_table))
		return 0;
	t = kvzalloc(array_size(DTS_HOT_SLOTS, sizeof(struct dts_hot_slot)),
		     GFP_KERNEL);
	if (!t)
		return -ENOMEM;
	spin_lock(&dts_hot_lock);
	if (dts_hot_table) {
		spin_unlock(&dts_hot_lock);
		kvfree(t);
		return 0;
	}
	dts_hot_table = t;
	spin_unlock(&dts_hot_lock);
	return 0;
}

static void dts_hot_stop(void)
{
	struct dts_hot_slot *old;

	spin_lock(&dts_hot_lock);
	old = dts_hot_table;
	dts_hot_table = NULL;
	spin_unlock(&dts_hot_lock);
	kvfree(old);
}

/* One recent read for @ino, deduplicated to one per file per minute.  A
 * single clock read keeps the READ fast path cheap (review #8).
 *
 * A fresh (empty) slot starts a clean history and counts this read.  The
 * historical update deduped against the slot's zero-initialized last_min,
 * which collides with the boot minute's index 0: the server's first-ever
 * read of an inode during its first minute was silently dropped, so a file
 * read at boot and again in a later single minute kept recent=1 and never
 * reached the mount-prefetch threshold (false-empty hot tuple set), while
 * the /proc manifest still listed it.  Reusing a slot for a new ino must
 * likewise not inherit the victim's counts.  The Rust golden counts the
 * first read unconditionally (Slot::note starts a fresh slot at count 1). */
static void dts_hot_note(u64 ino)
{
	struct dts_hot_slot *t = READ_ONCE(dts_hot_table);
	struct dts_hot_slot *s;
	u64 now_s, mix;
	u32 now, epoch, i, probe;

	if (!t || !ino)
		return;
	now_s = ktime_get_seconds();
	now = (u32)(now_s / 60);
	epoch = (u32)(now_s / DTS_HOT_EPOCH_S);
	mix = ino * 0x9E3779B97F4A7C15ULL;
	i = (u32)(mix >> 40) & DTS_HOT_MASK;
	for (probe = 0; probe < DTS_HOT_PROBE; probe++, i = (i + 1) & DTS_HOT_MASK) {
		u64 slot_ino = READ_ONCE(t[i].ino);

		if (slot_ino == ino && READ_ONCE(t[i].last_min) == now)
			return;	/* already counted this minute */
		if (!slot_ino || slot_ino == ino)
			break;
	}
	if (probe == DTS_HOT_PROBE)
		return;	/* table pressure: drop the sample */
	spin_lock(&dts_hot_lock);
	if (dts_hot_table != t) {
		spin_unlock(&dts_hot_lock);
		return;
	}
	s = &t[i];
	if (s->ino && s->ino != ino) {
		spin_unlock(&dts_hot_lock);
		return;	/* slot raced away: drop */
	}
	if (!s->ino) {
		/* Empty slot: start a clean history and count this read.  The
		 * incremental update below would dedup against the zero last_min
		 * in the boot minute and count nothing, and a slot reused for a
		 * new ino would inherit the victim's history. */
		s->ino = ino;
		s->last_min = now;
		s->epoch = epoch;
		s->reads = 1;
		s->prev = 0;
		s->prev_epoch = 0;
	} else if (s->last_min != now) {
		s->last_min = now;
		if (s->epoch == epoch) {
			s->reads++;	/* same epoch, new minute */
		} else {
			if (s->epoch + 1 == epoch && s->reads) {
				s->prev = s->reads;
				s->prev_epoch = s->epoch;
			} else {
				s->prev = 0;
				s->prev_epoch = 0;
			}
			s->reads = 1;
			s->epoch = epoch;
		}
	}
	spin_unlock(&dts_hot_lock);
}

static int dts_pf_hot_cmp(const void *a, const void *b)
{
	const struct dts_pf_hot *x = a, *y = b;

	if (x->recent != y->recent)
		return x->recent > y->recent ? -1 : 1;
	if (x->ino == y->ino)
		return 0;
	return x->ino < y->ino ? -1 : 1;
}

/* B13 hot manifest: ranked snapshot of the recent-read sketch for the
 * /proc/dtfs-srv/hot_manifest renderer (core.c).  Same ranking contract as
 * the prefetch hot pick: recent reads descending, ino ascending on ties.
 * The table is scanned under the slot spinlock (bounded, as
 * dts_pf_hot_select already does) and only live slots are returned. */
static int dts_hot_manifest_cmp(const void *a, const void *b)
{
	const struct dts_hot_manifest_entry *x = a, *y = b;

	if (x->recent != y->recent)
		return x->recent > y->recent ? -1 : 1;
	if (x->ino == y->ino)
		return 0;
	return x->ino < y->ino ? -1 : 1;
}

/* Fills @out with the ranked live hot set (top @max) and returns the count
 * through @out_n.  Fail-closed: a real allocation failure returns -ENOMEM
 * so the /proc renderer can surface an error instead of a false "empty"
 * manifest; only a stopped/absent sketch is a well-formed zero. */
int dts_hot_manifest_snapshot(struct dts_hot_manifest_entry *out, u32 max,
			      u32 *out_n)
{
	struct dts_hot_manifest_entry *all;
	struct dts_hot_slot *t = READ_ONCE(dts_hot_table);
	u32 now, n = 0, i;

	*out_n = 0;
	if (!out || !max)
		return 0;
	if (!t)		/* listener never started: no heat store to report */
		return 0;
	/* Rank the whole live set, then truncate: the manifest must expose
	 * the TOP @max by recent reads, not an arbitrary hash-order prefix.
	 * The scan buffer mirrors dts_pf_hot_select's (same slot count). */
	all = kvmalloc_array(DTS_HOT_SLOTS, sizeof(*all), GFP_KERNEL);
	if (!all)
		return -ENOMEM;
	now = (u32)(ktime_get_seconds() / DTS_HOT_EPOCH_S);
	spin_lock(&dts_hot_lock);
	t = dts_hot_table;
	if (!t) {
		spin_unlock(&dts_hot_lock);
		kvfree(all);
		return 0;
	}
	for (i = 0; i < DTS_HOT_SLOTS; i++) {
		struct dts_hot_slot *s = &t[i];
		u32 recent = 0;

		if (!s->ino)
			continue;
		if (s->epoch == now || s->epoch + 1 == now)
			recent += s->reads;
		if (s->prev_epoch == now || s->prev_epoch + 1 == now)
			recent += s->prev;
		if (!recent)
			continue;
		all[n].ino = s->ino;
		all[n].recent = recent;
		n++;
	}
	spin_unlock(&dts_hot_lock);
	sort(all, n, sizeof(*all), dts_hot_manifest_cmp, NULL);
	n = min_t(u32, n, max);
	memcpy(out, all, array_size(n, sizeof(*out)));
	kvfree(all);
	*out_n = n;
	return 0;
}

/* Pick the hot candidates once, when the directory phase finishes:
 * over-select 4x the file budget like the Rust golden so size filtering
 * still fills it.  Threshold/limits come from the current chunk's request,
 * matching the golden's per-chunk budget use.  Returns 0 on success
 * (including a legitimately empty hot set) and -ENOMEM when the ranking
 * buffers cannot be allocated: the caller must fail the frame rather than
 * answer it with a false "no hot files" (fail-closed). */
static int dts_pf_hot_select(struct dts_prefetch_cursor *c,
			     const struct dts_prefetch_budget *b)
{
	struct dts_hot_slot *t = READ_ONCE(dts_hot_table);
	struct dts_pf_hot *all;
	u32 limit, now, n = 0, i;

	if (c->hot)
		return 0;
	if (!t)		/* listener never started: no heat store to report */
		return 0;
	limit = min_t(u32, b->max_files, 1024U);
	if (!limit)
		return 0;
	limit = min_t(u32, limit * 4U, 4096U);
	all = kvzalloc(array_size(DTS_HOT_SLOTS, sizeof(*all)), GFP_KERNEL);
	if (!all)
		return -ENOMEM;
	now = (u32)(ktime_get_seconds() / DTS_HOT_EPOCH_S);
	spin_lock(&dts_hot_lock);
	t = dts_hot_table;
	if (!t) {
		spin_unlock(&dts_hot_lock);
		kvfree(all);
		return 0;
	}
	for (i = 0; i < DTS_HOT_SLOTS; i++) {
		struct dts_hot_slot *s = &t[i];
		u32 recent = 0;

		if (!s->ino)
			continue;
		if (s->epoch == now || s->epoch + 1 == now)
			recent += s->reads;
		if (s->prev_epoch == now || s->prev_epoch + 1 == now)
			recent += s->prev;
		if (!recent || recent < b->min_recent_reads)
			continue;
		all[n].ino = s->ino;
		all[n].recent = recent;
		n++;
	}
	spin_unlock(&dts_hot_lock);
	if (!n) {
		kvfree(all);
		return 0;
	}
	sort(all, n, sizeof(*all), dts_pf_hot_cmp, NULL);
	limit = min(limit, n);
	c->hot = kvzalloc(array_size(limit, sizeof(*c->hot)), GFP_KERNEL);
	if (!c->hot) {
		kvfree(all);
		return -ENOMEM;
	}
	memcpy(c->hot, all, array_size(limit, sizeof(*c->hot)));
	c->hot_len = limit;
	kvfree(all);
	return 0;
}

static int dts_op_mount_prefetch(struct dts_conn *conn,
				 const struct dtfs_request *req,
				 const u8 *payload, u8 *small,
				 struct dts_reply *rp)
{
	struct dts_prefetch_cursor *cur;
	struct dts_prefetch_budget b;
	unsigned long now = jiffies;
	u64 cursor_id, cursor_next, root, generation;
	u32 flags, n_dirs = 0, n_hot = 0, at, hot_at;
	bool done, hot_done, want_hot, kind_ok;
	u8 q[DTS_PF_REQ_BYTES];
	int err = 0;

	if (be32_to_cpu(req->payload_len) != DTS_PF_REQ_BYTES || !payload)
		return -EINVAL;
	/* The reply reuses conn->buffer, which currently holds the request. */
	memcpy(q, payload, DTS_PF_REQ_BYTES);
	cursor_id = get_unaligned_be64(q);
	flags = get_unaligned_be32(q + 8);
	if (flags & ~1U)
		return -EINVAL;
	dts_pf_parse_budget(q, &b);
	want_hot = (flags & 1U) && b.max_blob_bytes && b.max_files;
	root = be64_to_cpu(req->ino);

	mutex_lock(&dts_pf_reg.lock);
	if (!cursor_id) {
		if (!root) {
			mutex_unlock(&dts_pf_reg.lock);
			return -EINVAL;
		}
		cur = dts_pf_alloc_locked(conn, root, want_hot, &b, now);
		if (!cur) {
			mutex_unlock(&dts_pf_reg.lock);
			return -ENOMEM;
		}
		atomic64_inc(&dtfs_srv.stats.prefetch_ops);
	} else {
		cur = dts_pf_take_locked(conn, cursor_id, now);
		if (IS_ERR(cur)) {
			err = PTR_ERR(cur);
			mutex_unlock(&dts_pf_reg.lock);
			return err;
		}
	}
	mutex_unlock(&dts_pf_reg.lock);
	cur->last_used = now;

	at = 24;
	generation = atomic64_read(&dtfs_srv.ns_gen);
	while (!cur->dirs_done) {
		struct dts_inode *dir;
		u64 dir_ino, bytes = 0;
		u32 count = 0;
		bool trunc = false;

		if (cur->dirs_sent >= b.max_dirs ||
		    cur->entries_total >= b.max_entries ||
		    cur->meta_bytes >= b.max_meta_bytes) {
			cur->truncated = true;
			cur->dirs_done = true;
			break;
		}
		if (at - 24 >= b.frame_bytes)
			break;	/* chunk full: a later chunk resumes */
		/* C2: the record header needs 16 bytes and the trailing n_hot
		 * count always needs 4; start no record that cannot finish. */
		if (at + 16 > DTS_PAYLOAD_MAX - 4) {
			cur->truncated = true;
			cur->dirs_done = true;
			break;
		}
		if (cur->qhead == cur->qtail) {
			cur->dirs_done = true;
			break;
		}
		dir_ino = cur->queue[cur->qhead % cur->qcap];
		cur->qhead++;
		dir = dts_lookup_ino(dir_ino);
		if (IS_ERR(dir))
			continue;	/* vanished mid-walk: skip the record */
		if (dir->kind != DTS_KIND_DIR) {
			dts_put(dir);
			continue;
		}
		if (!dts_pf_uid_may_walk(cur->uid, dir)) {
			/* B13-C3: deny the walk identity this directory: emit no
			 * record and grow no frontier (subtree pruned).  Not a
			 * truncation -- the walk simply has nothing authorized to
			 * report here. */
			dts_put(dir);
			continue;
		}
		down_read(&dtfs_srv.ns_lock);
		at = dts_pf_emit_dir(cur, dir_ino, conn->buffer, at, dir, &b,
				     &count, &bytes, &trunc);
		up_read(&dtfs_srv.ns_lock);
		dts_put(dir);
		cur->dirs_sent++;
		cur->entries_total += count;
		cur->meta_bytes += bytes;
		cur->stat_dirs++;
		cur->stat_entries += count;
		if (trunc || cur->seen_full)
			cur->truncated = true;
		n_dirs++;
	}
	/* Hot-file phase: candidates are picked once when the directory phase
	 * finishes; the tuple is (ino, size, mtime_ns, recent) and the blob
	 * bytes themselves travel on the ordinary READ path.  A failed pick
	 * (allocation) fails the frame closed: answering with n_hot=0 would
	 * hand the client a false "no hot files" manifest.  The cursor is
	 * ours here (fresh allocation never registered; a resumed chunk was
	 * taken out of the registry). */
	if (cur->dirs_done && cur->want_hot && !cur->hot) {
		err = dts_pf_hot_select(cur, &b);
		if (err) {
			dts_pf_cursor_free(cur);
			return err;
		}
	}
	hot_at = at;
	at += 4;	/* n_hot count, patched after the records */
	while (cur->dirs_done && cur->want_hot && cur->hot_idx < cur->hot_len) {
		struct dts_pf_hot cand = cur->hot[cur->hot_idx];
		struct dts_inode *inode;
		u64 size, mtime_ns, remaining;

		if (cur->blob_files >= b.max_files ||
		    cur->blob_bytes >= b.max_blob_bytes) {
			cur->truncated = true;
			break;
		}
		if (at - 24 >= b.frame_bytes)
			break;	/* chunk full: the caller resumes */
		if (at + DTFS_PREFETCH_HOT_BYTES > DTS_PAYLOAD_MAX)
			break;
		cur->hot_idx++;
		inode = dts_lookup_ino(cand.ino);
		if (IS_ERR(inode))
			continue;	/* vanished: drop the candidate */
		mutex_lock(&inode->lock);
		size = inode->size;
		mtime_ns = inode->mtime_ns;
		kind_ok = inode->kind == DTS_KIND_REG;
		mutex_unlock(&inode->lock);
		dts_put(inode);
		remaining = b.max_blob_bytes - cur->blob_bytes;
		/* Size 0 is emitted too: the Rust golden pushes empty hot files
		 * as a bare tuple (the client reads zero bytes and skips). */
		if (!kind_ok || size > b.max_file_bytes || size > remaining)
			continue;
		put_unaligned_be64(cand.ino, conn->buffer + at);
		put_unaligned_be64(size, conn->buffer + at + 8);
		put_unaligned_be64(mtime_ns, conn->buffer + at + 16);
		put_unaligned_be32(cand.recent, conn->buffer + at + 24);
		at += DTFS_PREFETCH_HOT_BYTES;
		cur->blob_files++;
		cur->blob_bytes += size;
		n_hot++;
	}
	hot_done = !cur->want_hot || !cur->dirs_done ||
		   cur->blob_files >= b.max_files ||
		   cur->blob_bytes >= b.max_blob_bytes ||
		   cur->hot_idx >= cur->hot_len;
	done = cur->dirs_done && hot_done;
	cursor_next = done ? 0 : cur->id;
	put_unaligned_be64(cursor_next, conn->buffer);
	put_unaligned_be64(generation, conn->buffer + 8);
	put_unaligned_be32((done ? 1U : 0U) | (cur->truncated ? 2U : 0U) |
			   (cur->dirs_done ? 4U : 0U), conn->buffer + 16);
	put_unaligned_be32(n_dirs, conn->buffer + 20);
	put_unaligned_be32(n_hot, conn->buffer + hot_at);
	if (done) {
		atomic64_add(cur->stat_dirs, &dtfs_srv.stats.prefetch_dirs);
		atomic64_add(cur->stat_entries, &dtfs_srv.stats.prefetch_entries);
		atomic64_add(cur->blob_files, &dtfs_srv.stats.prefetch_hot);
		dts_pf_cursor_free(cur);
	} else {
		cur->last_used = jiffies;
		mutex_lock(&dts_pf_reg.lock);
		list_add_tail(&cur->node, &dts_pf_reg.cursors);
		dts_pf_reg.count++;	/* take_locked removed it for the chunk */
		mutex_unlock(&dts_pf_reg.lock);
	}
	(void)small;
	/* C2: everything above is bounded by DTS_PAYLOAD_MAX - 4 (records) and
	 * DTS_PAYLOAD_MAX (hot tuples); this asserts the invariant before the
	 * frame length is handed to the send path. */
	if (WARN_ON_ONCE(at > DTS_PAYLOAD_MAX))
		return -EIO;
	rp->data = conn->buffer;
	rp->len = at;
	return 0;
}

static int dts_op_create(struct dts_conn *conn, const struct dtfs_request *req,
			 const u8 *payload, u8 *small, struct dts_reply *rp,
			 u16 opcode)
{
	struct dts_inode *parent, *inode;
	u64 owner = be64_to_cpu(req->offset);
	u32 uid = owner >> 32;
	u32 gid = owner & 0xffffffff;
	u32 flags = be32_to_cpu(req->flags);
	u32 len = be32_to_cpu(req->payload_len);
	u32 kind;
	u32 rdev = 0;
	struct dts_create_credit credit;
	int ret;

	ret = dts_name_valid(payload, len);
	if (ret) {
		pr_info_ratelimited("dtfs_srv: name rejected op=%u len=%u head=%*phN\\n",
				    opcode, len, len > 16 ? 16 : (int)len, payload);
		return ret;
	}
	switch (opcode) {
	case DTFS_CREATE:
		kind = DTS_KIND_REG;
		break;
	case DTFS_MKDIR:
		kind = DTS_KIND_DIR;
		break;
	default:
		kind = dts_mknod_kind(flags);
		rdev = (u32)be64_to_cpu(req->size);
		if (!kind)
			return -EOPNOTSUPP;
		break;
	}

	/* Rank 9 (A10): the namespace-entry admission may sleep for
	 * pressure_wait_ms; reserve it BEFORE taking ns_lock so a CREATE storm
	 * can never park the namespace (and the data plane) behind one budget
	 * wait.  dts_create_inode_credited() consumes or releases both credits
	 * on every path, exactly like the internally charged allocators. */
	credit.dirent = sizeof(struct dts_dirent) + (u64)len + 1;
	credit.inode = sizeof(struct dts_inode);
	ret = dts_budget_reserve(credit.dirent + credit.inode);
	if (ret)
		return ret;
	atomic64_inc(&dtfs_srv.stats.create_credit_hoisted);
	down_write(&dtfs_srv.ns_lock);
	parent = dts_inode_get_locked(be64_to_cpu(req->ino));
	if (!parent) {
		up_write(&dtfs_srv.ns_lock);
		dts_budget_release(credit.dirent + credit.inode);
		return -ENOENT;
	}
	inode = dts_create_inode_credited(parent, payload, len, kind, flags,
					  uid, gid, rdev, NULL, 0, &credit);
	if (IS_ERR(inode)) {
		ret = PTR_ERR(inode);
		goto out_parent;
	}
	dts_stat_fill((struct dtfs_stat *)small, inode);
	dts_inode_put_locked(inode);
	ret = 0;
out_parent:
	dts_inode_put_locked(parent);
	up_write(&dtfs_srv.ns_lock);
	if (!ret) {
		rp->data = small;
		rp->len = sizeof(struct dtfs_stat);
		atomic64_inc(&dtfs_srv.stats.create);
	}
	return ret;
}

static int dts_op_open(struct dts_conn *conn, const struct dtfs_request *req,
		       const u8 *payload, u8 *small, struct dts_reply *rp)
{
	struct dts_inode *inode;
	struct dts_handle *handle;
	__be64 fh;

	inode = dts_lookup_ino(be64_to_cpu(req->ino));
	if (IS_ERR(inode))
		return PTR_ERR(inode);
	handle = dts_handle_open(inode, conn->mount_id, conn->uid,
				 be32_to_cpu(req->flags), be64_to_cpu(req->fh),
				 false);
	dts_put(inode);
	if (IS_ERR(handle))
		return PTR_ERR(handle);
	fh = cpu_to_be64(handle->fh);
	memcpy(small, &fh, sizeof(fh));
	rp->data = small;
	rp->len = sizeof(fh);
	atomic64_inc(&dtfs_srv.stats.open);
	return 0;
}

static int dts_op_close(struct dts_conn *conn, const struct dtfs_request *req,
			const u8 *payload, u8 *small, struct dts_reply *rp)
{
	int ret;

	down_write(&dtfs_srv.ns_lock);
	ret = dts_handle_close(be64_to_cpu(req->fh), conn->mount_id);
	up_write(&dtfs_srv.ns_lock);
	if (!ret)
		atomic64_inc(&dtfs_srv.stats.close);
	return ret;
}

/* One read item: shared by READ and READ_BATCH.  Returns a negative errno
 * and leaves *out_len at the number of bytes produced.  When @direct_rp is
 * non-NULL (plain READ under the reply_zerocopy arm) the item first tries to
 * pin the chunk payloads and let the reply reference them; otherwise, or on
 * any hole/pin failure, it copies into `out`. */
static int dts_read_item(struct dts_conn *conn, u64 ino, u64 fh, u64 offset,
			 u32 size, u8 *out, u32 *out_len, bool allow_direct)
{
	struct dts_inode *inode;
	u32 open_flags;
	int ret;

	*out_len = 0;
	conn->reply_npins = 0;
	if (!size)
		return 0;
	if (size > DTS_PAYLOAD_MAX)
		return -E2BIG;
	ret = dts_open_handle(ino, fh, conn->mount_id, &inode, &open_flags);
	if (ret)
		return ret;
	if ((open_flags & O_ACCMODE) == O_WRONLY) {
		dts_put(inode);
		return -EBADF;
	}
	if (inode->kind != DTS_KIND_REG) {
		dts_put(inode);
		return -EINVAL;
	}
	mutex_lock(&inode->lock);
	if (allow_direct && READ_ONCE(dts_param_reply_zerocopy)) {
		u32 npins = 0;
		int ok = dts_file_read_pinned(inode, offset, size,
					      conn->reply_pins,
					      DTS_REPLY_MAX_PINS, &npins,
					      out_len);

		if (ok > 0) {
			/* Fully pinned: the reply references chunk memory and
			 * dts_send_reply() releases the pins after the flush. */
			conn->reply_npins = npins;
			mutex_unlock(&inode->lock);
			dts_put(inode);
			return 0;
		}
		/* Partial extents, holes, evicted chunks or a pin failure:
		 * fall back to the copying read (anything the direct attempt
		 * pinned was already released). */
	}
	ret = dts_file_read(inode, offset, size, out, out_len);
	mutex_unlock(&inode->lock);
	dts_put(inode);
	return ret;
}

static int dts_write_mtime_validate(u32 flags, u64 mtime_ns)
{
	u32 mflags = flags & DTFS_WRITE_FLAG_MTIME_MASK;

	if (!mflags)
		return 0;
	if (mflags == DTFS_WRITE_FLAG_KEEP_MTIME)
		return 0;
	if (mflags == DTFS_WRITE_FLAG_SET_MTIME && mtime_ns)
		return 0;
	return -EINVAL;
}

/* One write item: shared by WRITE and WRITE_BATCH. */
static int dts_write_item(struct dts_conn *conn, u64 ino, u64 fh, u64 offset,
			  const u8 *data, u32 len, u32 mtime_flags,
			  u64 mtime_ns, u32 *written)
{
	struct dts_inode *inode;
	u32 open_flags;
	int ret;

	*written = 0;
	if (!len)
		return 0;
	/* A11-C3: the frame receive path already copied this payload from the
	 * socket into the connection frame buffer (conn->buffer); account the
	 * per-item bytes here, where both WRITE and WRITE_BATCH meet. */
	dts_memcopy_account(&dtfs_srv.stats.memcopy_bytes_recv,
			    &dtfs_srv.stats.memcopy_ops_recv, len);
	ret = dts_open_handle(ino, fh, conn->mount_id, &inode, &open_flags);
	if (ret)
		return ret;
	if ((open_flags & O_ACCMODE) == O_RDONLY) {
		dts_put(inode);
		return -EBADF;
	}
	if (inode->kind != DTS_KIND_REG) {
		dts_put(inode);
		return -EINVAL;
	}
	mutex_lock(&inode->lock);
	ret = dts_file_write_mtime(inode, offset, data, len, mtime_flags,
				   mtime_ns);
	/* PRD digest-xattr (D01-C5): drop before the ack, under the inode
	 * lock that serializes it with a concurrent SETXATTR of the digest.
	 * Dropped even when the write reports EBUSY (fail-closed: a partial
	 * mutation must never leave a trusted digest behind). */
	dts_digest_xattr_drop(inode);
	mutex_unlock(&inode->lock);
	dts_put(inode);
	if (!ret)
		*written = len;
	return ret;
}

static int dts_op_read(struct dts_conn *conn, const struct dtfs_request *req,
		       const u8 *payload, u8 *small, struct dts_reply *rp)
{
	/* size 在请求头是 __be64：必须按 64 位解码后再收敛到 u32。早期 M1 骨架
	 * 用 be32_to_cpu(req->size) 会把高 32 位（小端下即内存前 4 字节）当值，
	 * 任何 <2^32 的长度都读成 0，READ 变成“空成功”，客户端把零页标为
	 * uptodate——coldremount/warmread 全零的根因。 */
	u64 size64 = be64_to_cpu(req->size);
	u32 size = size64 > DTS_PAYLOAD_MAX ? DTS_PAYLOAD_MAX : (u32)size64;
	u32 rflags = be32_to_cpu(req->flags);
	u32 out_len = 0;
	int ret;

	if (!size)
		return 0;
	ret = dts_read_item(conn, be64_to_cpu(req->ino), be64_to_cpu(req->fh),
			    be64_to_cpu(req->offset), size, conn->buffer,
			    &out_len, true);
	if (ret)
		return ret;
	if (conn->reply_npins) {
		/* Zero-copy reply: dts_send_reply() sends the pinned chunk
		 * segments and drops the pins after the flush. */
		dts_chunk_note_reply_direct(out_len);
	} else {
		rp->data = conn->buffer;
	}
	rp->len = out_len;
	atomic64_inc(&dtfs_srv.stats.read_ops);
	atomic64_add(out_len, &dtfs_srv.stats.read_bytes);
	/* Mount-prefetch hot accounting: one sample per file per minute.  A
	 * prefetch/readahead-warming frame (flags bit0, QA-001 B13-C5) is not a
	 * user access and must not heat the file; an unflagged frame keeps the
	 * historical count. */
	if (!(rflags & DTFS_READ_FLAG_NOHEAT))
		dts_hot_note(be64_to_cpu(req->ino));
	return 0;
}

static int dts_op_write(struct dts_conn *conn, const struct dtfs_request *req,
			const u8 *payload, u8 *small, struct dts_reply *rp)
{
	u32 len = be32_to_cpu(req->payload_len);
	u32 mflags = be32_to_cpu(req->flags);
	u64 mtime_ns = be64_to_cpu(req->size);
	u32 written = 0;
	__be64 value;
	int ret;

	ret = dts_write_mtime_validate(mflags, mtime_ns);
	if (ret)
		return ret;
	ret = dts_write_item(conn, be64_to_cpu(req->ino), be64_to_cpu(req->fh),
			     be64_to_cpu(req->offset), payload, len,
			     mflags, mtime_ns, &written);
	if (ret)
		return ret;
	value = cpu_to_be64(written);
	memcpy(small, &value, sizeof(value));
	rp->data = small;
	rp->len = sizeof(value);
	atomic64_inc(&dtfs_srv.stats.write_ops);
	atomic64_add(written, &dtfs_srv.stats.write_bytes);
	/* W2 frame census: largest inbound single-write frame payload. */
	if (len > atomic64_read(&dtfs_srv.stats.write_frame_max))
		atomic64_set(&dtfs_srv.stats.write_frame_max, len);
	return 0;
}

/*
 * READ_BATCH(31): count + count x 28-byte {ino, fh, offset, size}.  Reply is
 * per item {errno, length} with the data appended for successes.  The frozen
 * kernel client's read cohort sends this whenever it merged more than one
 * fault, without a CAPS gate, so a server that answers ENOSYS loses every
 * merged read.
 */
static int dts_op_read_batch(struct dts_conn *conn, const struct dtfs_request *req,
			     const u8 *payload, u8 *small, struct dts_reply *rp)
{
	struct {
		u64 ino, fh, offset;
		u32 size;
	} *items;
	u32 count, plen = be32_to_cpu(req->payload_len);
	u32 at = DTFS_BATCH_HEADER_BYTES, pos = 0, i;
	bool no_heat = be32_to_cpu(req->flags) & DTFS_READ_FLAG_NOHEAT;
	u64 bytes = 0;

	if (plen < DTFS_BATCH_HEADER_BYTES)
		return -EINVAL;
	count = get_unaligned_be32(payload);
	if (count < 1 || count > DTFS_BATCH_MAX_ITEMS)
		return -EINVAL;
	if (plen != DTFS_BATCH_HEADER_BYTES + count * DTFS_BATCH_ITEM_BYTES)
		return -EINVAL;
	items = kmalloc_array(count, sizeof(*items), GFP_KERNEL);
	if (!items)
		return -ENOMEM;
	for (i = 0; i < count; i++) {
		items[i].ino = get_unaligned_be64(payload + at);
		items[i].fh = get_unaligned_be64(payload + at + 8);
		items[i].offset = get_unaligned_be64(payload + at + 16);
		items[i].size = get_unaligned_be32(payload + at + 24);
		at += DTFS_BATCH_ITEM_BYTES;
		if (!items[i].size || items[i].size > DTFS_BATCH_MAX_ITEM) {
			kfree(items);
			return -EINVAL;
		}
	}
	for (i = 0; i < count; i++) {
		u32 size = items[i].size;
		u32 out_len = 0;
		int err;

		/* Bound the response before writing into the buffer; one bad
		 * item reports E2BIG and the rest of the batch continues. */
		if (pos + DTFS_BATCH_REPLY_BYTES + size > DTS_PAYLOAD_MAX) {
			err = -E2BIG;
		} else {
			err = dts_read_item(conn, items[i].ino, items[i].fh,
					    items[i].offset, size,
					    conn->buffer + pos + DTFS_BATCH_REPLY_BYTES,
					    &out_len, false);
		}
		put_unaligned_be32(err ? -err : 0, conn->buffer + pos);
		put_unaligned_be32(err ? 0 : out_len,
				   conn->buffer + pos + sizeof(__be32));
		pos += DTFS_BATCH_REPLY_BYTES + (err ? 0 : out_len);
		if (!err) {
			atomic64_inc(&dtfs_srv.stats.read_ops);
			if (!no_heat)
				dts_hot_note(items[i].ino);
			bytes += out_len;
		}
	}
	kfree(items);
	rp->data = conn->buffer;
	rp->len = pos;
	atomic64_inc(&dtfs_srv.stats.read_batches);
	atomic64_add(bytes, &dtfs_srv.stats.read_bytes);
	return 0;
}

/* WRITE_BATCH(32): count + count x (28-byte record + data).  Reply is
 * count x {errno, written}; per-item failures never abort the batch. */
static int dts_op_write_batch(struct dts_conn *conn, const struct dtfs_request *req,
			      const u8 *payload, u8 *small, struct dts_reply *rp)
{
	u32 plen = be32_to_cpu(req->payload_len);
	u32 mflags = be32_to_cpu(req->flags);
	u64 mtime_ns = be64_to_cpu(req->size);
	u32 count, at = DTFS_BATCH_HEADER_BYTES, i;
	u64 bytes = 0;
	int mret = dts_write_mtime_validate(mflags, mtime_ns);

	if (mret)
		return mret;
	/* W2 (T33): the per-item bound must follow the connection's negotiated
	 * write-frame ceiling.  The frame-level gate accepts WRITE_BATCH
	 * payloads up to DTFS_WRITE_FRAME_MAX on a connection that granted
	 * DTFS_CAP_WRITE_FRAME_4M, but this parser still capped every item at
	 * the frozen 1 MiB limit, so a 4 MiB writeback batch was answered
	 * -EINVAL and the client surfaced EIO at fsync (A10 4 MiB arm,
	 * 2026-11-21: server dmesg op=32 err=-22 plen=4190268). */
	u32 item_max = (READ_ONCE(conn->caps_granted) &
			DTFS_CAP_WRITE_FRAME_4M) ?
		       DTFS_WRITE_FRAME_MAX : DTFS_MAX_PAYLOAD;

	if (plen < DTFS_BATCH_HEADER_BYTES)
		return -EINVAL;
	count = get_unaligned_be32(payload);
	if (count < 1 || count > DTFS_BATCH_MAX_ITEMS)
		return -EINVAL;
	/* Pre-validate every item header and exact total length before mutating
	 * any inode so a malformed trailing item cannot leave partial writes. */
	{
		u32 scan = DTFS_BATCH_HEADER_BYTES;

		for (i = 0; i < count; i++) {
			u32 size;

			if (!dtfs_wire_fits(scan, DTFS_BATCH_ITEM_BYTES, plen))
				return -EINVAL;
			size = get_unaligned_be32(payload + scan + 24);
			scan += DTFS_BATCH_ITEM_BYTES;
			if (!size || size > item_max ||
			    !dtfs_wire_fits(scan, size, plen))
				return -EINVAL;
			scan += size;
		}
		if (scan != plen)
			return -EINVAL;
	}
	for (i = 0; i < count; i++) {
		u64 ino, fh, offset;
		u32 size, written = 0;
		int err;

		ino = get_unaligned_be64(payload + at);
		fh = get_unaligned_be64(payload + at + 8);
		offset = get_unaligned_be64(payload + at + 16);
		size = get_unaligned_be32(payload + at + 24);
		at += DTFS_BATCH_ITEM_BYTES;
		err = dts_write_item(conn, ino, fh, offset, payload + at, size,
				     mflags, mtime_ns, &written);
		put_unaligned_be32(err ? -err : 0, small + i * DTFS_BATCH_REPLY_BYTES);
		put_unaligned_be32(written,
				   small + i * DTFS_BATCH_REPLY_BYTES + sizeof(__be32));
		at += size;
		if (!err) {
			atomic64_inc(&dtfs_srv.stats.write_ops);
			bytes += written;
		}
	}
	rp->data = small;
	rp->len = count * DTFS_BATCH_REPLY_BYTES;
	atomic64_inc(&dtfs_srv.stats.write_batches);
	atomic64_add(bytes, &dtfs_srv.stats.write_bytes);
	/* W2 frame census: largest inbound WRITE_BATCH frame payload. */
	if (plen > atomic64_read(&dtfs_srv.stats.write_frame_max))
		atomic64_set(&dtfs_srv.stats.write_frame_max, plen);
	return 0;
}

static int dts_op_setattr(struct dts_conn *conn, const struct dtfs_request *req,
			  const u8 *payload, u8 *small, struct dts_reply *rp)
{
	struct dtfs_setattr sa;
	struct dts_inode *inode;
	u32 valid, flags = be32_to_cpu(req->flags);
	struct timespec64 now;
	int ret;

	if (be32_to_cpu(req->payload_len) != sizeof(sa))
		return -EINVAL;
	memcpy(&sa, payload, sizeof(sa));
	valid = be32_to_cpu(sa.valid);
	if (flags & ~3)
		return -EINVAL;
	if ((flags & 1) && valid != 16)
		return -EINVAL;
	if ((flags & 2) && !(valid & 8))
		return -EINVAL;
	if (valid & ~63)
		return -EINVAL;

	inode = dts_lookup_ino(be64_to_cpu(req->ino));
	if (IS_ERR(inode))
		return PTR_ERR(inode);
	if (inode->snap_owned) {
		dts_put(inode);
		return -EROFS;	/* volatile snapshot copies are frozen */
	}
	if (valid & 8) {
		u64 fh = be64_to_cpu(req->fh);

		if (!(flags & 2)) {
			if (fh) {
				struct dts_inode *hino;
				u32 hflags;

				ret = dts_handle_acquire(fh, inode->ino,
							 conn->mount_id, &hino,
							 &hflags);
				if (ret) {
					dts_put(inode);
					return ret;
				}
				dts_put(hino);
				if ((hflags & O_ACCMODE) == O_RDONLY) {
					dts_put(inode);
					return -EBADF;
				}
			}
		}
	}

	mutex_lock(&inode->lock);
	if (valid & 8) {
		ret = dts_file_truncate(inode, be64_to_cpu(sa.size));
		if (ret) {
			mutex_unlock(&inode->lock);
			dts_put(inode);
			return ret;
		}
		/* PRD digest-xattr: a size change is a content change. */
		dts_digest_xattr_drop(inode);
	}
	if (valid & 1)
		inode->mode = be32_to_cpu(sa.mode) & 07777;
	if (valid & 2)
		inode->uid = be32_to_cpu(sa.uid);
	if (valid & 4)
		inode->gid = be32_to_cpu(sa.gid);
	if (valid & 16)
		inode->atime_ns = be64_to_cpu(sa.atime_ns);
	if (valid & 32)
		inode->mtime_ns = be64_to_cpu(sa.mtime_ns);
	if (!(flags & 1) && (valid & (1 | 2 | 4 | 8 | 16 | 32))) {
		ktime_get_real_ts64(&now);
		inode->ctime_ns = timespec64_to_ns(&now);
	}
	inode->generation++;
	dts_stat_fill((struct dtfs_stat *)small, inode);
	mutex_unlock(&inode->lock);
	dts_export_mark(inode);
	dts_put(inode);
	rp->data = small;
	rp->len = sizeof(struct dtfs_stat);
	atomic64_inc(&dtfs_srv.stats.setattr);
	return 0;
}

static int dts_op_readdir(struct dts_conn *conn, const struct dtfs_request *req,
			  const u8 *payload, u8 *small, struct dts_reply *rp)
{
	struct dts_inode *dir;
	struct dts_dirent *de;
	u64 start = be64_to_cpu(req->offset);
	u64 size64 = be64_to_cpu(req->size);
	u32 size = size64 > DTS_PAYLOAD_MAX ? DTS_PAYLOAD_MAX : (u32)size64;
	u32 at = 4, count = 0;
	u64 index = 0;
	int ret = 0;

	if (size < 4 + 4 + sizeof(struct dtfs_stat) + 1)
		return -EINVAL;
	dir = dts_lookup_ino(be64_to_cpu(req->ino));
	if (IS_ERR(dir))
		return PTR_ERR(dir);
	if (dir->kind != DTS_KIND_DIR) {
		dts_put(dir);
		return -ENOTDIR;
	}

	down_read(&dtfs_srv.ns_lock);
	list_for_each_entry(de, &dir->u.dir.entries, node) {
		struct dts_inode *child;
		u32 need;

		if (index++ < start)
			continue;
		need = 4 + sizeof(struct dtfs_stat) + de->len;
		if (at + need > size)
			break;
		put_unaligned_be32(de->len, conn->buffer + at);
		at += 4;
		child = dts_inode_get_locked(de->ino);
		if (child) {
			mutex_lock(&child->lock);
			dts_stat_fill((struct dtfs_stat *)(conn->buffer + at), child);
			mutex_unlock(&child->lock);
			refcount_dec(&child->refs);
		} else {
			memset(conn->buffer + at, 0, sizeof(struct dtfs_stat));
		}
		at += sizeof(struct dtfs_stat);
		memcpy(conn->buffer + at, de->name, de->len);
		at += de->len;
		count++;
	}
	up_read(&dtfs_srv.ns_lock);
	dts_put(dir);

	put_unaligned_be32(count, conn->buffer);
	rp->data = conn->buffer;
	rp->len = at;
	atomic64_inc(&dtfs_srv.stats.readdir);
	return ret;
}

/*
 * READDIR_COOKIE(39): resume-after-cookie variant of READDIR(4).  The
 * cursor is a per-entry cookie assigned from a global monotonic counter at
 * creation and stable for the entry's life, walked in creation order
 * (dir->u.dir.ck_entries).  A client that re-issues the call while the
 * directory is being mutated therefore never skips an entry that existed
 * the whole time, which the legacy index cursor over the name-sorted list
 * does (rustc's deps scan turned such a skip into E0463).  Reply:
 * u32 count + (u32 name_len, stat, u64 cookie, name bytes)*.
 */
static int dts_op_readdir_cookie(struct dts_conn *conn, const struct dtfs_request *req,
				 const u8 *payload, u8 *small, struct dts_reply *rp)
{
	struct dts_inode *dir;
	struct dts_dirent *de;
	u64 start = be64_to_cpu(req->offset);
	u64 size64 = be64_to_cpu(req->size);
	u32 size = size64 > DTS_PAYLOAD_MAX ? DTS_PAYLOAD_MAX : (u32)size64;
	u32 at = 4, count = 0;

	if (size < 4 + 4 + sizeof(struct dtfs_stat) + 8 + 1)
		return -EINVAL;
	dir = dts_lookup_ino(be64_to_cpu(req->ino));
	if (IS_ERR(dir))
		return PTR_ERR(dir);
	if (dir->kind != DTS_KIND_DIR) {
		dts_put(dir);
		return -ENOTDIR;
	}

	down_read(&dtfs_srv.ns_lock);
	list_for_each_entry(de, &dir->u.dir.ck_entries, ck_node) {
		struct dts_inode *child;
		u32 need;

		if (de->cookie <= start)
			continue;
		need = 4 + sizeof(struct dtfs_stat) + 8 + de->len;
		if (at + need > size)
			break;
		put_unaligned_be32(de->len, conn->buffer + at);
		at += 4;
		child = dts_inode_get_locked(de->ino);
		if (child) {
			mutex_lock(&child->lock);
			dts_stat_fill((struct dtfs_stat *)(conn->buffer + at), child);
			mutex_unlock(&child->lock);
			refcount_dec(&child->refs);
		} else {
			memset(conn->buffer + at, 0, sizeof(struct dtfs_stat));
		}
		at += sizeof(struct dtfs_stat);
		put_unaligned_be64(de->cookie, conn->buffer + at);
		at += 8;
		memcpy(conn->buffer + at, de->name, de->len);
		at += de->len;
		count++;
	}
	up_read(&dtfs_srv.ns_lock);
	dts_put(dir);

	put_unaligned_be32(count, conn->buffer);
	rp->data = conn->buffer;
	rp->len = at;
	atomic64_inc(&dtfs_srv.stats.readdir);
	return 0;
}

static int dts_op_readlink(struct dts_conn *conn, const struct dtfs_request *req,
			   const u8 *payload, u8 *small, struct dts_reply *rp)
{
	struct dts_inode *inode;
	u32 len;

	inode = dts_lookup_ino(be64_to_cpu(req->ino));
	if (IS_ERR(inode))
		return PTR_ERR(inode);
	if (inode->kind != DTS_KIND_SYMLINK) {
		dts_put(inode);
		return -EINVAL;
	}
	mutex_lock(&inode->lock);
	len = inode->u.symlink.len;
	memcpy(conn->buffer, inode->u.symlink.target, len);
	mutex_unlock(&inode->lock);
	dts_put(inode);
	rp->data = conn->buffer;
	rp->len = len;
	atomic64_inc(&dtfs_srv.stats.readlink);
	return 0;
}

static int dts_op_link(struct dts_conn *conn, const struct dtfs_request *req,
		       const u8 *payload, u8 *small, struct dts_reply *rp)
{
	struct dts_inode *inode, *dir;
	u32 len = be32_to_cpu(req->payload_len);
	int ret;

	ret = dts_name_valid(payload, len);
	if (ret)
		return ret;
	down_write(&dtfs_srv.ns_lock);
	inode = dts_inode_get_locked(be64_to_cpu(req->ino));
	dir = dts_inode_get_locked(be64_to_cpu(req->fh));
	if (!inode || !dir) {
		ret = -ENOENT;
		goto out;
	}
	ret = dts_link_inode(inode, dir, payload, len);
	if (!ret)
		dts_stat_fill((struct dtfs_stat *)small, inode);
out:
	if (inode)
		dts_inode_put_locked(inode);
	if (dir)
		dts_inode_put_locked(dir);
	up_write(&dtfs_srv.ns_lock);
	if (!ret) {
		rp->data = small;
		rp->len = sizeof(struct dtfs_stat);
		atomic64_inc(&dtfs_srv.stats.link);
	}
	return ret;
}

static int dts_op_symlink(struct dts_conn *conn, const struct dtfs_request *req,
			  const u8 *payload, u8 *small, struct dts_reply *rp)
{
	struct dts_inode *parent, *inode;
	u64 owner = be64_to_cpu(req->offset);
	u32 plen = be32_to_cpu(req->payload_len);
	u32 name_len, target_len;
	int ret;

	if (plen < 4)
		return -EINVAL;
	name_len = get_unaligned_be32(payload);
	if (name_len > plen - 4)
		return -EINVAL;
	target_len = plen - 4 - name_len;
	ret = dts_name_valid(payload + 4, name_len);
	if (ret)
		return ret;

	down_write(&dtfs_srv.ns_lock);
	parent = dts_inode_get_locked(be64_to_cpu(req->ino));
	if (!parent) {
		ret = -ENOENT;
		goto out;
	}
	inode = dts_create_inode(parent, payload + 4, name_len,
				 DTS_KIND_SYMLINK, 0777, owner >> 32,
				 owner & 0xffffffff, 0,
				 payload + 4 + name_len, target_len);
	if (IS_ERR(inode)) {
		ret = PTR_ERR(inode);
	} else {
		dts_stat_fill((struct dtfs_stat *)small, inode);
		dts_inode_put_locked(inode);
		ret = 0;
	}
	dts_inode_put_locked(parent);
out:
	up_write(&dtfs_srv.ns_lock);
	if (!ret) {
		rp->data = small;
		rp->len = sizeof(struct dtfs_stat);
		atomic64_inc(&dtfs_srv.stats.symlink);
	}
	return ret;
}

static int dts_op_unlink(struct dts_conn *conn, const struct dtfs_request *req,
			 const u8 *payload, u8 *small, struct dts_reply *rp,
			 bool rmdir)
{
	struct dts_inode *parent;
	u32 len = be32_to_cpu(req->payload_len);
	int ret;

	ret = dts_name_valid(payload, len);
	if (ret)
		return ret;
	down_write(&dtfs_srv.ns_lock);
	parent = dts_inode_get_locked(be64_to_cpu(req->ino));
	if (!parent) {
		ret = -ENOENT;
	} else {
		ret = dts_unlink_inode(parent, payload, len, rmdir);
		dts_inode_put_locked(parent);
	}
	up_write(&dtfs_srv.ns_lock);
	if (!ret) {
		rp->data = NULL;
		rp->len = 0;
		atomic64_inc(&dtfs_srv.stats.unlink);
	}
	return ret;
}

static int dts_op_rename(struct dts_conn *conn, const struct dtfs_request *req,
			 const u8 *payload, u8 *small, struct dts_reply *rp)
{
	struct dts_inode *old_dir, *new_dir;
	u32 plen = be32_to_cpu(req->payload_len);
	u32 old_len, new_len;
	int ret;

	if (plen < 5)
		return -EINVAL;
	old_len = get_unaligned_be32(payload);
	if (old_len > plen - 4)
		return -EINVAL;
	new_len = plen - 4 - old_len;
	ret = dts_name_valid(payload + 4, old_len);
	if (ret)
		return ret;
	ret = dts_name_valid(payload + 4 + old_len, new_len);
	if (ret)
		return ret;

	down_write(&dtfs_srv.ns_lock);
	old_dir = dts_inode_get_locked(be64_to_cpu(req->ino));
	new_dir = dts_inode_get_locked(be64_to_cpu(req->fh));
	if (!old_dir || !new_dir) {
		ret = -ENOENT;
	} else {
		ret = dts_rename_inode(old_dir, payload + 4, old_len, new_dir,
				       payload + 4 + old_len, new_len,
				       be32_to_cpu(req->flags));
	}
	if (old_dir)
		dts_inode_put_locked(old_dir);
	if (new_dir)
		dts_inode_put_locked(new_dir);
	up_write(&dtfs_srv.ns_lock);
	if (!ret) {
		rp->data = NULL;
		rp->len = 0;
		atomic64_inc(&dtfs_srv.stats.rename);
	}
	return ret;
}

static int dts_op_statfs(struct dts_conn *conn, const struct dtfs_request *req,
			 const u8 *payload, u8 *small, struct dts_reply *rp)
{
	u64 used = atomic64_read(&dtfs_srv.used_bytes);
	/* Advertised capacity is decoupled from the admission budget (user
	 * ruling 2026-11-16): df shows 1024 TiB by default while max_bytes
	 * still bounds what the store holds; exhaustion surfaces as bounded
	 * waiting/EBUSY, not as a client-visible capacity limit.  used stays
	 * truthful for reconciliation.  Clamp so a misconfigured tiny
	 * statfs_bytes can never underflow the free counters. */
	u64 cap_pages = max_t(u64, (u64)READ_ONCE(dts_param_statfs_bytes),
			      16ULL << 20) >> PAGE_SHIFT;
	u64 used_pages = min(used >> PAGE_SHIFT, cap_pages);
	/* Live inode count, not next_ino: client ino leases draw from a 2^40+
	 * cursor, so next_ino only tracks the small server-allocated range and
	 * used to report ~245 used / ~1M free on a namespace with 1.2M inodes. */
	u64 used_inodes = (u64)atomic64_read(&dtfs_srv.stats.inodes_live);
	__be64 *vals = (__be64 *)small;

	vals[0] = cpu_to_be64(cap_pages);
	vals[1] = cpu_to_be64(cap_pages - used_pages);
	vals[2] = cpu_to_be64(cap_pages - used_pages);
	vals[3] = cpu_to_be64(DTS_STATFS_INODES);
	vals[4] = cpu_to_be64(DTS_STATFS_INODES > used_inodes ?
			      DTS_STATFS_INODES - used_inodes : 0);
	vals[5] = cpu_to_be64(PAGE_SIZE);
	vals[6] = cpu_to_be64(DTS_NAME_MAX);
	rp->data = small;
	rp->len = 7 * sizeof(__be64);
	atomic64_inc(&dtfs_srv.stats.statfs);
	return 0;
}

/* USAGE(43): cached per-directory subtree usage (bytes/files), 60 s TTL.
 * See dtfs_srv_usage.c and kernel/WIRE.md. */
static int dts_op_usage(struct dts_conn *conn, const struct dtfs_request *req,
			const u8 *payload, u8 *small, struct dts_reply *rp)
{
	struct dts_inode *inode;
	u32 flags = be32_to_cpu(req->flags);
	u64 wait64 = be64_to_cpu(req->size);
	u32 wait_ms = wait64 > U32_MAX ? U32_MAX : (u32)wait64;
	int ret;

	if (flags & ~(DTFS_USAGE_REFRESH | DTFS_USAGE_WAIT))
		return -EINVAL;
	if (be32_to_cpu(req->payload_len))
		return -EINVAL;
	inode = dts_lookup_ino(be64_to_cpu(req->ino));
	if (IS_ERR(inode))
		return PTR_ERR(inode);
	if (inode->kind != DTS_KIND_DIR) {
		dts_put(inode);
		return -ENOTDIR;
	}
	ret = dts_usage_query(inode->ino, flags, wait_ms,
			      (struct dtfs_usage_reply *)small);
	dts_put(inode);
	if (ret)
		return ret;
	rp->data = small;
	rp->len = sizeof(struct dtfs_usage_reply);
	return 0;
}

/* DTFS_SNAPSHOT(45): volatile kernel-side snapshot registry.  Actions travel
 * in the request header flags; layouts and errno contract are frozen in
 * dtf1_proto.h and prd/kernel-snapshot.md.  LIST replies are built in the
 * connection frame buffer (like READDIR); the other replies fit `small`. */
static int dts_op_snapshot(struct dts_conn *conn, const struct dtfs_request *req,
			   const u8 *payload, u8 *small, struct dts_reply *rp)
{
	u32 action = be32_to_cpu(req->flags);
	u32 len = be32_to_cpu(req->payload_len);
	u64 ino = be64_to_cpu(req->ino);
	u64 offset = be64_to_cpu(req->offset);
	u64 size = be64_to_cpu(req->size);
	u32 out_len = 0;
	int ret;

	if (be64_to_cpu(req->fh))
		return -EINVAL;
	switch (action) {
	case DTFS_SNAP_CREATE:
		if (offset || size)
			return -EINVAL;
		ret = dts_snap_create(conn->uid, ino, payload, len, small,
				      &out_len);
		if (!ret) {
			rp->data = small;
			rp->len = out_len;
		}
		return ret;
	case DTFS_SNAP_LIST: {
		u32 max_entries;

		if (ino || len)
			return -EINVAL;
		if (!size)
			max_entries = DTFS_SNAP_LIST_DEFAULT;
		else if (size > DTFS_SNAP_LIST_MAX)
			max_entries = DTFS_SNAP_LIST_MAX;
		else
			max_entries = (u32)size;
		ret = dts_snap_list(offset, max_entries, conn->buffer,
				    DTS_PAYLOAD_MAX, &out_len);
		if (!ret) {
			rp->data = conn->buffer;
			rp->len = out_len;
		}
		return ret;
	}
	case DTFS_SNAP_DELETE:
		if (ino || offset || size)
			return -EINVAL;
		ret = dts_snap_delete(conn->uid, payload, len, small, &out_len);
		if (!ret) {
			rp->data = small;
			rp->len = out_len;
		}
		return ret;
	case DTFS_SNAP_CLONE: {
		struct dtfs_snap_clone_request hdr;
		u32 nlen, tlen;
		const char *name, *target;

		if (offset || size || len < sizeof(hdr))
			return -EINVAL;
		memcpy(&hdr, payload, sizeof(hdr));
		if (hdr.reserved)
			return -EINVAL;
		nlen = be32_to_cpu(hdr.snap_name_len);
		tlen = be32_to_cpu(hdr.target_len);
		if ((u64)sizeof(hdr) + nlen + tlen != len)
			return -EINVAL;
		name = payload + sizeof(hdr);
		target = name + nlen;
		ret = dts_snap_clone(ino, name, nlen, target, tlen, small,
				     &out_len);
		if (!ret) {
			rp->data = small;
			rp->len = out_len;
		}
		return ret;
	}
	default:
		return -EINVAL;
	}
}

/* Rank 9 residual: unlike dts_op_create, this handler still charges the
 * create branch inside ns_lock (the entry may already exist, so the charge is
 * not known before the lookup).  Same pattern, next batch. */
static int dts_op_create_open(struct dts_conn *conn, const struct dtfs_request *req,
			      const u8 *payload, u8 *small, struct dts_reply *rp)
{
	struct dts_inode *parent, *inode;
	struct dts_handle *handle;
	u64 owner = be64_to_cpu(req->offset);
	u32 flags = be32_to_cpu(req->flags);
	u32 mode = (u32)be64_to_cpu(req->size);
	u32 len = be32_to_cpu(req->payload_len);
	u32 created = 0;
	__be64 fh;
	__be32 created_be;
	int ret;

	ret = dts_name_valid(payload, len);
	if (ret)
		return ret;

	down_write(&dtfs_srv.ns_lock);
	parent = dts_inode_get_locked(be64_to_cpu(req->ino));
	if (!parent) {
		ret = -ENOENT;
		goto out;
	}
	inode = NULL;
	if (parent->kind == DTS_KIND_DIR) {
		struct dts_dirent *de = dts_dirent_find(parent, payload, len);

		if (de)
			inode = dts_inode_get_locked(de->ino);
	}
	if (inode) {
		if (flags & O_EXCL) {
			ret = -EEXIST;
			dts_inode_put_locked(inode);
			inode = NULL;
			goto out_parent;
		}
		if (inode->kind != DTS_KIND_REG) {
			ret = -EISDIR;
			dts_inode_put_locked(inode);
			inode = NULL;
			goto out_parent;
		}
	} else {
		inode = dts_create_inode(parent, payload, len, DTS_KIND_REG,
					 mode, owner >> 32, owner & 0xffffffff,
					 0, NULL, 0);
		if (IS_ERR(inode)) {
			ret = PTR_ERR(inode);
			inode = NULL;
			goto out_parent;
		}
		created = 1;
	}
	handle = dts_handle_open(inode, conn->mount_id, conn->uid, flags, 0, false);
	if (IS_ERR(handle)) {
		ret = PTR_ERR(handle);
		dts_inode_put_locked(inode);
		inode = NULL;
		goto out_parent;
	}
	dts_stat_fill((struct dtfs_stat *)small, inode);
	dts_inode_put_locked(inode);
	inode = NULL;
	fh = cpu_to_be64(handle->fh);
	created_be = cpu_to_be32(created);
	memcpy(small + sizeof(struct dtfs_stat), &fh, sizeof(fh));
	memcpy(small + sizeof(struct dtfs_stat) + sizeof(fh), &created_be,
	       sizeof(created_be));
	ret = 0;
out_parent:
	dts_inode_put_locked(parent);
out:
	up_write(&dtfs_srv.ns_lock);
	if (!ret) {
		rp->data = small;
		rp->len = sizeof(struct dtfs_stat) + sizeof(__be64) + sizeof(__be32);
		atomic64_inc(&dtfs_srv.stats.create);
		atomic64_inc(&dtfs_srv.stats.open);
	}
	return ret;
}

static int dts_op_tmpfile(struct dts_conn *conn, const struct dtfs_request *req,
			  const u8 *payload, u8 *small, struct dts_reply *rp)
{
	struct dts_inode *parent, *inode;
	struct dts_handle *handle;
	u64 owner = be64_to_cpu(req->offset);
	u32 mode = be32_to_cpu(req->flags);
	__be64 fh;
	int ret;

	down_write(&dtfs_srv.ns_lock);
	parent = dts_inode_get_locked(be64_to_cpu(req->ino));
	if (!parent) {
		ret = -ENOENT;
		goto out;
	}
	/* An unnamed inode: no dirent, nlink 0; the pin handle below is what
	 * keeps it reachable (and un-reaped) until the client adopts or
	 * closes it. */
	inode = dts_create_unnamed(parent, DTS_KIND_REG, mode,
				   owner >> 32, owner & 0xffffffff);
	if (IS_ERR(inode)) {
		ret = PTR_ERR(inode);
		goto out_parent;
	}
	handle = dts_handle_open(inode, conn->mount_id, conn->uid,
				 O_RDWR, 0, true);
	if (IS_ERR(handle)) {
		ret = PTR_ERR(handle);
		dts_inode_put_locked(inode);
		goto out_parent;
	}
	dts_stat_fill((struct dtfs_stat *)small, inode);
	dts_inode_put_locked(inode);
	fh = cpu_to_be64(handle->fh);
	memcpy(small + sizeof(struct dtfs_stat), &fh, sizeof(fh));
	ret = 0;
out_parent:
	dts_inode_put_locked(parent);
out:
	up_write(&dtfs_srv.ns_lock);
	if (!ret) {
		rp->data = small;
		rp->len = sizeof(struct dtfs_stat) + sizeof(__be64);
	}
	return ret;
}

static int dts_op_claim(struct dts_conn *conn, const struct dtfs_request *req,
			const u8 *payload, u8 *small, struct dts_reply *rp)
{
	struct dts_mount *mount;
	int ret;

	if (!conn->mount_id)
		return -EINVAL;
	mount = dts_mount_get(conn->mount_id, conn->uid);
	if (IS_ERR(mount))
		return PTR_ERR(mount);
	ret = dts_claim(conn->mount_id, be64_to_cpu(req->ino),
			be32_to_cpu(req->flags),
			(struct dtfs_claim_reply *)small);
	if (!ret) {
		rp->data = small;
		rp->len = sizeof(struct dtfs_claim_reply);
		atomic64_inc(&dtfs_srv.stats.claim);
	}
	return ret;
}

/* Test-only: clear capability bits from the CAPS grant so the VM gate can
 * prove the client-side EOPNOTSUPP fallback (e.g. caps_clear=32 removes
 * DTFS_CAP_CLONE, and FICLONE must then fail locally without sending a
 * CLONE frame).  Never set this on a production service. */
static unsigned int dts_param_caps_clear;
module_param_named(caps_clear, dts_param_caps_clear, uint, 0644);
MODULE_PARM_DESC(caps_clear, "test-only: capability bits to clear from CAPS grants");

static int dts_op_caps(struct dts_conn *conn, const struct dtfs_request *req,
		       const u8 *payload, u8 *small, struct dts_reply *rp)
{
	struct dtfs_caps_request caps;
	struct dtfs_caps_reply *reply = (struct dtfs_caps_reply *)small;
	u32 granted = DTFS_CAP_BATCH | DTFS_CAP_META_BATCH |
		      DTFS_CAP_LOOKUP_OPEN | DTFS_CAP_CLONE |
		      DTFS_CAP_READDIR_COOKIE | DTFS_CAP_LOOKUP_BATCH |
		      DTFS_CAP_LOCAL_META | DTFS_CAP_JOURNAL_V2 |
		      DTFS_CAP_USAGE |
		      DTFS_CAP_MOUNT_PREFETCH | DTFS_CAP_SNAPSHOT |
		      DTFS_CAP_JOURNAL_BIG | DTFS_CAP_META_UNLINK |
		      DTFS_CAP_DIGEST_VER |
		      /* W2: this build's receive path accepts 4 MiB write
		       * frames; a client only sends them when this bit is
		       * granted (a caps_clear test arm removes it). */
		      DTFS_CAP_WRITE_FRAME_4M |
		      /* 0.1.5: WRITE/WRITE_BATCH header flags carry mtime
		       * preservation/override so delayed writeback never
		       * clobbers client utimensat/write timestamps. */
		      DTFS_CAP_WRITE_MTIME;

	if (be32_to_cpu(req->payload_len) != sizeof(caps))
		return -EINVAL;
	memcpy(&caps, payload, sizeof(caps));
	if (caps.reserved ||
	    be32_to_cpu(caps.data_min) > be32_to_cpu(caps.data_max))
		return -EINVAL;
	/* LOCAL_META（客户端本地元数据权威/单写者快路径）只在服务端真正强制
	 * exclusive claim 时授予（H12）：关掉 claim_enforce 就不广告该能力。 */
	/* LOOKUP_OPEN(36) 与 CLONE(38)（协议头已冻结，CLONE 处理器由并行会话接线）
	 * 随本批能力一起授予；数据通道保持关闭。READDIR_COOKIE(39) 提供
	 * 目录变更下不跳条目的稳定游标（并发构建 E0463 根因），老客户端不请求
	 * 时继续走位置游标的 READDIR(4)。caps_clear 仅供测试注入能力缺失。 */
	memset(reply, 0, sizeof(*reply));
	if (!dts_claim_enforce())
		granted &= ~(DTFS_CAP_LOCAL_META | DTFS_CAP_JOURNAL_V2 |
			     DTFS_CAP_JOURNAL_BIG);
	reply->granted_caps = cpu_to_be32(granted & ~dts_param_caps_clear);
	/* W2: remember the grant on this connection; the frame gate only
	 * admits >1 MiB write frames where the bit was actually granted. */
	conn->caps_granted = be32_to_cpu(reply->granted_caps);
	rp->data = small;
	rp->len = sizeof(*reply);
	atomic64_inc(&dtfs_srv.stats.caps);
	return 0;
}

static int dts_op_fallocate(struct dts_conn *conn, const struct dtfs_request *req,
			    const u8 *payload, u8 *small, struct dts_reply *rp)
{
	struct dts_inode *inode;
	u32 open_flags;
	u32 mode = be32_to_cpu(req->flags);
	u64 offset = be64_to_cpu(req->offset);
	u64 length = be64_to_cpu(req->size);
	int ret;

	if (!length || offset > DTS_MAX_FILE_SIZE ||
	    length > DTS_MAX_FILE_SIZE - offset)
		return -EINVAL;
	if (mode & ~FALLOC_FL_KEEP_SIZE)
		return -EOPNOTSUPP;
	ret = dts_open_handle(be64_to_cpu(req->ino), be64_to_cpu(req->fh),
			      conn->mount_id, &inode, &open_flags);
	if (ret)
		return ret;
	if ((open_flags & O_ACCMODE) == O_RDONLY) {
		dts_put(inode);
		return -EBADF;
	}
	if (inode->kind != DTS_KIND_REG) {
		dts_put(inode);
		return -EINVAL;
	}
	if (inode->snap_owned) {
		dts_put(inode);
		return -EROFS;	/* volatile snapshot copies are frozen */
	}
	/* The store is sparse; fallocate only needs the size guarantee.  Growth
	 * goes through dts_tree_truncate() so a pending-truncate watermark is
	 * settled first (H2): FALLOC must never expose bytes a shrink failed to
	 * release, and a still-blocked release surfaces as retryable EBUSY. */
	mutex_lock(&inode->lock);
	if (!(mode & FALLOC_FL_KEEP_SIZE) && offset + length > inode->size) {
		/* No extent tree yet: the growth can only read as holes, so the
		 * size update is safe without the watermark machinery. */
		if (inode->tree)
			ret = dts_tree_truncate(inode, offset + length);
		else {
			inode->size = offset + length;
			ret = 0;
		}
	} else {
		ret = 0;
	}
	if (!ret) {
		inode->generation++;
		/* PRD digest-xattr: preallocation may expose new zero bytes and
		 * is listed as an invalidating mutation; fail-closed like WRITE. */
		dts_digest_xattr_drop(inode);
	}
	mutex_unlock(&inode->lock);
	if (!ret)
		dts_export_mark(inode);
	dts_put(inode);
	if (ret)
		return ret;
	rp->data = NULL;
	rp->len = 0;
	return 0;
}

static int dts_op_lseek(struct dts_conn *conn, const struct dtfs_request *req,
			const u8 *payload, u8 *small, struct dts_reply *rp)
{
	struct dts_inode *inode;
	u32 whence = be32_to_cpu(req->flags);
	u64 offset = be64_to_cpu(req->offset);
	__be64 value;

	if (whence != SEEK_DATA && whence != SEEK_HOLE)
		return -EINVAL;
	inode = dts_lookup_ino(be64_to_cpu(req->ino));
	if (IS_ERR(inode))
		return PTR_ERR(inode);
	if (inode->kind != DTS_KIND_REG) {
		dts_put(inode);
		return -EINVAL;
	}
	mutex_lock(&inode->lock);
	if (offset >= inode->size) {
		mutex_unlock(&inode->lock);
		dts_put(inode);
		return -ENXIO;
	}
	/* M1 treats every byte below EOF as data (pages are allocated lazily,
	 * but a hole reads as zeroes just like data would). */
	value = cpu_to_be64(whence == SEEK_HOLE ? inode->size : offset);
	mutex_unlock(&inode->lock);
	dts_put(inode);
	memcpy(small, &value, sizeof(value));
	rp->data = small;
	rp->len = sizeof(value);
	return 0;
}

static int dts_op_heartbeat(struct dts_conn *conn, const struct dtfs_request *req,
			    const u8 *payload, u8 *small, struct dts_reply *rp)
{
	int ret = dts_mount_heartbeat(conn->mount_id);

	if (!ret)
		atomic64_inc(&dtfs_srv.stats.heartbeat);
	return ret;
}

/*
 * M1 has no xattr storage.  This is not optional boilerplate: the VFS create
 * path asks for the parent's default POSIX ACL (GETXATTR) and treats only
 * ENODATA/EOPNOTSUPP as "no ACL" (client dtfs_get_acl).  A blanket ENOSYS
 * here made every open(O_CREAT) fail with "Function not implemented".
 */
/*
 * XATTR 真实存储（M3 前置，overlayfs 依赖 trusted.overlay.* 与 ACL xattr）。
 * 名称/值原样存储，权限与命名空间策略由客户端 VFS/LSM 负责。
 */
static int dts_op_xattr_get(struct dts_conn *conn, const struct dtfs_request *req,
			    const u8 *payload, u8 *small, struct dts_reply *rp)
{
	struct dts_inode *inode;
	char name[XATTR_NAME_MAX + 1];
	u32 nlen = be32_to_cpu(req->payload_len);
	u32 out_len = 0;
	int ret;

	if (!nlen || nlen > XATTR_NAME_MAX)
		return -EINVAL;
	memcpy(name, payload, nlen);
	inode = dts_lookup_ino(be64_to_cpu(req->ino));
	if (IS_ERR(inode))
		return PTR_ERR(inode);
	mutex_lock(&inode->lock);
	ret = dts_xattr_get(inode, name, nlen, conn->buffer, &out_len);
	mutex_unlock(&inode->lock);
	dts_put(inode);
	if (ret)
		return ret;
	rp->data = conn->buffer;
	rp->len = out_len;
	return 0;
}

static int dts_op_xattr_list(struct dts_conn *conn, const struct dtfs_request *req,
			     const u8 *payload, u8 *small, struct dts_reply *rp)
{
	struct dts_inode *inode;
	u32 out_len = 0;
	int ret;

	inode = dts_lookup_ino(be64_to_cpu(req->ino));
	if (IS_ERR(inode))
		return PTR_ERR(inode);
	mutex_lock(&inode->lock);
	ret = dts_xattr_list(inode, conn->buffer, DTS_PAYLOAD_MAX, &out_len);
	mutex_unlock(&inode->lock);
	dts_put(inode);
	if (ret)
		return ret;
	rp->data = conn->buffer;
	rp->len = out_len;
	return 0;
}

static int dts_op_xattr_set(struct dts_conn *conn, const struct dtfs_request *req,
			    const u8 *payload, u8 *small, struct dts_reply *rp)
{
	struct dts_inode *inode;
	u32 plen = be32_to_cpu(req->payload_len);
	u32 flags = be32_to_cpu(req->flags);
	u64 exp_gen = be64_to_cpu(req->offset);
	bool ver = flags & DTFS_XATTR_SET_FLAG_EXPECT_GEN;
	u32 nlen, vlen;
	int ret;

	if (plen < 4)
		return -EINVAL;
	nlen = get_unaligned_be32(payload);
	if (!nlen || nlen > XATTR_NAME_MAX || 4 + nlen > plen)
		return -EINVAL;
	vlen = plen - 4 - nlen;
	/* D01-C5 content-version precondition (DTFS_CAP_DIGEST_VER): the
	 * header offset carries the generation the client's hash covers.
	 * Scoped to the configured digest name -- a versioned set of any
	 * other xattr is protocol misuse. */
	if (ver) {
		if (!dts_digest_xattr_same(payload + 4, nlen))
			return -EINVAL;
		flags &= ~DTFS_XATTR_SET_FLAG_EXPECT_GEN;
	}
	inode = dts_lookup_ino(be64_to_cpu(req->ino));
	if (IS_ERR(inode))
		return PTR_ERR(inode);
	if (inode->snap_owned) {
		dts_put(inode);
		return -EROFS;	/* volatile snapshot copies are frozen */
	}
	mutex_lock(&inode->lock);
	if (ver && inode->generation != exp_gen) {
		/* A content change landed between the client's hash and this
		 * set: fail closed (retryable) instead of publishing a stale
		 * digest.  The lock serializes this with the write-path drop
		 * and generation bump in dts_write_item/dts_file_write. */
		mutex_unlock(&inode->lock);
		dts_put(inode);
		atomic64_inc(&dtfs_srv.stats.digest_xattr_gen_rejects);
		return -EAGAIN;
	}
	ret = dts_xattr_set(inode, payload + 4, nlen, payload + 4 + nlen,
			    vlen, flags);
	mutex_unlock(&inode->lock);
	dts_put(inode);
	return ret;
}

static int dts_op_xattr_remove(struct dts_conn *conn, const struct dtfs_request *req,
			       const u8 *payload, u8 *small, struct dts_reply *rp)
{
	struct dts_inode *inode;
	char name[XATTR_NAME_MAX + 1];
	u32 nlen = be32_to_cpu(req->payload_len);
	int ret;

	if (!nlen || nlen > XATTR_NAME_MAX)
		return -EINVAL;
	memcpy(name, payload, nlen);
	inode = dts_lookup_ino(be64_to_cpu(req->ino));
	if (IS_ERR(inode))
		return PTR_ERR(inode);
	if (inode->snap_owned) {
		dts_put(inode);
		return -EROFS;	/* volatile snapshot copies are frozen */
	}
	mutex_lock(&inode->lock);
	ret = dts_xattr_remove(inode, name, nlen);
	mutex_unlock(&inode->lock);
	dts_put(inode);
	return ret;
}

static int dts_op_endmount(struct dts_conn *conn, const struct dtfs_request *req,
			   const u8 *payload, u8 *small, struct dts_reply *rp)
{
	u64 mount_id = conn->mount_id;

	if (!mount_id)
		return -EINVAL;
	/* B12: the caller is unbound before the reclaim so the mount's connection
	 * drop does not shut this socket down -- the ENDMOUNT response still has
	 * to go out.  Every other connection of the mount is closed by
	 * dts_conns_drop_mount() and releases its pin when it retires. */
	conn->mount_id = 0;
	conn->authed = false;
	dts_mount_reclaim(mount_id, true, false);
	atomic64_inc(&dtfs_srv.stats.endmount);
	return 0;
}

/* 单项执行：把 META_BATCH 项翻译成普通请求后复用既有处理器。
 * slot 引用（flags bit0）暂不支持，逐项 -EOPNOTSUPP（内核客户端不使用）。 */
static int dts_claim_gate_op(struct dts_conn *conn, u16 opcode,
			     const struct dtfs_request *req, const u8 *payload);

static int dts_run_meta_item(struct dts_conn *conn, u16 op, __be64 ino, __be64 fh,
			     __be64 offset, __be64 size, __be32 op_flags,
			     const u8 *body, u32 body_len, u8 *small,
			     struct dts_reply *rp)
{
	int err_gate;
	struct dtfs_request r = {
		.magic = cpu_to_be32(DTFS_MAGIC),
		.version = cpu_to_be16(DTFS_VERSION),
		.opcode = cpu_to_be16(op),
		.ino = ino,
		.fh = fh,
		.offset = offset,
		.size = size,
		.flags = op_flags,
		/* Body-carrying handlers (SETATTR/CREATE/UNLINK/...) read the
		 * payload through payload_len; without it every such item
		 * answered EINVAL (found by the attr_sync SETATTR batching:
		 * image-layer chmods silently stopped persisting). */
		.payload_len = cpu_to_be32(body_len),
	};

	/* H12: the batched metadata path mutates namespace content exactly like
	 * the standalone opcodes, so it must pass the same claim gate. */
	err_gate = dts_claim_gate_op(conn, op, &r, body);
	if (err_gate)
		return err_gate;
	switch (op) {
	case DTFS_GETATTR:
		return dts_op_getattr(conn, &r, body, small, rp);
	case DTFS_CREATE:
	case DTFS_MKDIR:
	case DTFS_MKNOD:
		return dts_op_create(conn, &r, body, small, rp, op);
	case DTFS_CLOSE:
		return dts_op_close(conn, &r, body, small, rp);
	case DTFS_WRITE:
		return dts_op_write(conn, &r, body, small, rp);
	case DTFS_SETATTR:
		return dts_op_setattr(conn, &r, body, small, rp);
	/* META_BATCH UNLINK/RMDIR items (DTFS_CAP_META_UNLINK): the parent
	 * ino travels in the item slot and the name in the bodies section,
	 * exactly like the single opcodes; items apply strictly in frame
	 * order under the per-item claim gate, each taking ns_lock write and
	 * returning its own errno in the reply vector, encoded positive like
	 * the rest of META_BATCH (ENOENT absent name, EISDIR/ENOTDIR,
	 * ENOTEMPTY, EROFS on snapshots).  Replay convention: the batch is
	 * postcondition-idempotent like the single op -- success (0) means
	 * this item removed the name; a replayed item for an already-absent
	 * name reports ENOENT (absence at apply time is safe: the client's
	 * retry path treats -ENOENT as already-done), and replaying a frame
	 * never resurrects or re-deletes anything.  CREATE replays keep the
	 * batch's pre-existing -EEXIST convention.  The digest-xattr drop
	 * fires per item inside dts_unlink_inode before the item result. */
	case DTFS_UNLINK:
		return dts_op_unlink(conn, &r, body, small, rp, false);
	case DTFS_RMDIR:
		return dts_op_unlink(conn, &r, body, small, rp, true);
	case DTFS_RENAME:
		return dts_op_rename(conn, &r, body, small, rp);
	case DTFS_LINK:
		return dts_op_link(conn, &r, body, small, rp);
	case DTFS_SYMLINK:
		return dts_op_symlink(conn, &r, body, small, rp);
	case DTFS_FSYNC:
		atomic64_inc(&dtfs_srv.stats.fsync_ops);
		return 0;
	case DTFS_CREATE_OPEN:
		return dts_op_create_open(conn, &r, body, small, rp);
	default:
		return -EOPNOTSUPP;
	}
}

/* ---------------- local-first metadata: ino lease + journal ---------------- */
static int dts_op_ino_lease(struct dts_conn *conn, const struct dtfs_request *req,
			    const u8 *payload, u8 *small, struct dts_reply *rp)
{
	struct dtfs_ino_lease *lease = (struct dtfs_ino_lease *)small;
	u64 base;
	u32 count;

	dts_ino_lease_alloc(&base, &count);
	lease->base = cpu_to_be64(base);
	lease->count = cpu_to_be32(count);
	lease->reserved = 0;
	rp->data = small;
	rp->len = sizeof(*lease);
	atomic64_inc(&dtfs_srv.stats.ino_leases);
	return 0;
}

/* J_SETATTR: same semantics as dts_op_setattr without the handle-permission
 * check (the client owns the only writer).  jflags bit0 = keep ctime;
 * bit1 (JOURNAL v2 extension) appends be64 expected_generation and rejects
 * the record with -ESTALE when the inode's current generation differs --
 * the multi-writer stale-setattr guard. */
static int dts_journal_setattr(const u8 *body, u32 body_len, u32 *errc)
{
	struct dtfs_setattr sa;
	struct dts_inode *inode;
	struct timespec64 now;
	u64 ino, expected = 0;
	u32 valid, jflags;
	bool has_expected;
	int ret = 0;

	if (body_len != 8 + sizeof(sa) + 4 &&
	    body_len != 8 + sizeof(sa) + 4 + 8)
		return -EINVAL;
	ino = get_unaligned_be64(body);
	memcpy(&sa, body + 8, sizeof(sa));
	jflags = get_unaligned_be32(body + 8 + sizeof(sa));
	has_expected = jflags & DTFS_J_SETATTR_FLAG_GEN;
	if (has_expected) {
		if (body_len != 8 + sizeof(sa) + 4 + 8)
			return -EINVAL;
		expected = get_unaligned_be64(body + 8 + sizeof(sa) + 4);
	} else if (body_len != 8 + sizeof(sa) + 4) {
		return -EINVAL;
	}
	valid = be32_to_cpu(sa.valid);
	if ((valid & ~63) ||
	    (jflags & ~(DTFS_J_SETATTR_FLAG_KEEP_CTIME |
			DTFS_J_SETATTR_FLAG_GEN)))
		return -EINVAL;
	inode = dts_lookup_ino(ino);
	if (IS_ERR(inode)) {
		/* Per-record result: the client drops non-EBUSY failures and
		 * must not lose the rest of the frame. */
		*errc = PTR_ERR(inode);
		return 0;
	}
	if (inode->snap_owned) {
		dts_put(inode);
		*errc = -EROFS;	/* volatile snapshot copies are frozen */
		return 0;
	}
	mutex_lock(&inode->lock);
	if (has_expected && inode->generation != expected) {
		mutex_unlock(&inode->lock);
		dts_put(inode);
		*errc = -ESTALE;	/* another writer changed it first */
		return 0;
	}
	if (valid & 8) {
		ret = dts_file_truncate(inode, be64_to_cpu(sa.size));
		if (ret) {
			mutex_unlock(&inode->lock);
			dts_put(inode);
			*errc = ret;
			return 0;
		}
		/* PRD digest-xattr: journaled truncate is a content change too. */
		dts_digest_xattr_drop(inode);
	}
	if (valid & 1)
		inode->mode = be32_to_cpu(sa.mode) & 07777;
	if (valid & 2)
		inode->uid = be32_to_cpu(sa.uid);
	if (valid & 4)
		inode->gid = be32_to_cpu(sa.gid);
	if (valid & 16)
		inode->atime_ns = be64_to_cpu(sa.atime_ns);
	if (valid & 32)
		inode->mtime_ns = be64_to_cpu(sa.mtime_ns);
	if (!(jflags & 1)) {
		ktime_get_real_ts64(&now);
		inode->ctime_ns = timespec64_to_ns(&now);
	}
	inode->generation++;
	mutex_unlock(&inode->lock);
	dts_export_mark(inode);
	dts_put(inode);
	*errc = 0;
	return 0;
}

static int dts_journal_xattr(const u8 *body, u32 body_len, u32 type, u32 *errc)
{
	struct dts_inode *inode;
	u64 ino;
	u32 nlen, vlen = 0;
	int ret;

	if (body_len < (type == DTFS_J_XATTR_SET ? 16U : 12U))
		return -EINVAL;
	ino = get_unaligned_be64(body);
	nlen = get_unaligned_be32(body + 8);
	if (!nlen || nlen > XATTR_NAME_MAX)
		return -EINVAL;
	if (type == DTFS_J_XATTR_SET) {
		vlen = get_unaligned_be32(body + 12);
		/* Bound vlen before the length equality: 16 + nlen + vlen is
		 * a u32 sum that a frame-supplied vlen could wrap. */
		if (vlen > XATTR_SIZE_MAX || body_len != 16 + nlen + vlen)
			return -EINVAL;
	} else if (body_len != 12 + nlen) {
		return -EINVAL;
	}
	inode = dts_lookup_ino(ino);
	if (IS_ERR(inode)) {
		*errc = PTR_ERR(inode);
		return 0;
	}
	if (inode->snap_owned) {
		dts_put(inode);
		*errc = -EROFS;	/* volatile snapshot copies are frozen */
		return 0;
	}
	mutex_lock(&inode->lock);
	if (type == DTFS_J_XATTR_SET)
		ret = dts_xattr_set(inode, (const char *)body + 16, nlen,
				    body + 16 + nlen, vlen, 0);
	else
		ret = dts_xattr_remove(inode, (const char *)body + 12, nlen);
	mutex_unlock(&inode->lock);
	if (type == DTFS_J_XATTR_SET) {
		if (!ret)
			atomic64_inc(&dtfs_srv.stats.journal_xattr_sets);
		else
			atomic64_inc(&dtfs_srv.stats.journal_xattr_errors);
	}
	dts_put(inode);
	/* A remove of an absent name (-ENODATA) or an unsupported name is an
	 * idempotent/rejected record, not a malformed frame: report it per
	 * item so the rest of the batch still applies. */
	*errc = ret;
	return 0;
}

/* Apply one journal record.  Returns 0 and fills *errc on a well-formed
 * record (errc is the per-record result, idempotent replays are errc=0);
 * returns a negative errno only when the frame itself is malformed.
 * @v2 selects the JOURNAL v2 multi-writer guard contract: a name occupied
 * by / replaced with a different ino than the record expects is -ESTALE
 * instead of being silently skipped or reported as -EEXIST, because a v2
 * frame's replays are answered from the dedup ring and never reach the
 * guards (so "the old name is gone" can only mean someone else changed it). */
static int dts_journal_one(u32 type, const u8 *body, u32 blen, bool v2,
			   u32 *errc)
{
	struct dts_inode *dir = NULL, *ndir = NULL, *inode = NULL;
	u32 name_len, mode, uid, gid, rdev, flags;
	u64 ino;
	int ret = 0;

	*errc = 0;
	switch (type) {
	case DTFS_J_CREATE:
	case DTFS_J_SYMLINK: {
		u32 target_len = 0, hdr = type == DTFS_J_CREATE ? 36U : 40U;

		if (blen < hdr)
			return -EINVAL;
		ino = get_unaligned_be64(body + 8);
		mode = get_unaligned_be32(body + 16);
		uid = get_unaligned_be32(body + 20);
		gid = get_unaligned_be32(body + 24);
		rdev = get_unaligned_be32(body + 28);
		name_len = get_unaligned_be32(body + 32);
		if (type == DTFS_J_SYMLINK)
			target_len = get_unaligned_be32(body + 36);
		if (!ino || !name_len || name_len > NAME_MAX ||
		    (unsigned long long)hdr + name_len + target_len != blen)
			return -EINVAL;
		{
			u32 kind = dts_mknod_kind(mode);
			const char *name = (const char *)body + hdr;

			if (type == DTFS_J_CREATE && (mode & S_IFMT) == S_IFDIR)
				kind = DTS_KIND_DIR;
			/* dts_mknod_kind() has no S_IFLNK arm (mknod never makes
			 * symlinks), but the journal does. */
			if (type == DTFS_J_SYMLINK)
				kind = DTS_KIND_SYMLINK;
			if (!kind)
				return -EINVAL;
			down_write(&dtfs_srv.ns_lock);
			dir = dts_inode_get_locked(get_unaligned_be64(body)); /* dir */
			if (!dir) {
				*errc = -ENOENT;
			} else if (dir->kind != DTS_KIND_DIR) {
				*errc = -ENOTDIR;
			} else {
				struct dts_dirent *de = dts_dirent_find(dir, name, name_len);

				if (de && de->ino == ino) {
					ret = 0; /* replayed */
				} else if (de) {
					*errc = v2 ? -ESTALE : -EEXIST;
				} else {
					inode = dts_create_inode_at(dir, name, name_len,
								     kind, mode & 07777,
								     uid, gid, rdev,
								     type == DTFS_J_SYMLINK ?
								     (const char *)body + hdr + name_len : NULL,
								     target_len, ino);
					if (IS_ERR(inode))
						*errc = PTR_ERR(inode);
				}
			}
			if (inode && !IS_ERR(inode))
				dts_inode_put_locked(inode);
			if (dir)
				dts_inode_put_locked(dir);
			up_write(&dtfs_srv.ns_lock);
		}
		break;
	}
	case DTFS_J_UNLINK:
		if (blen < 24)
			return -EINVAL;
		name_len = get_unaligned_be32(body + 20);
		if (!name_len || name_len > NAME_MAX || blen != 24 + name_len)
			return -EINVAL;
		down_write(&dtfs_srv.ns_lock);
		dir = dts_inode_get_locked(get_unaligned_be64(body));
		if (!dir) {
			*errc = -ENOENT;
		} else if (dir->kind != DTS_KIND_DIR) {
			*errc = -ENOTDIR;
			dts_inode_put_locked(dir);
		} else {
			u64 exp_ino = get_unaligned_be64(body + 8);
			struct dts_dirent *de =
				dts_dirent_find(dir, (const char *)body + 24, name_len);

			flags = get_unaligned_be32(body + 16);
			if (!de)
				*errc = 0;	/* v1 replay: postcondition holds */
			else if (exp_ino && de->ino != exp_ino)
				*errc = v2 ? -ESTALE : 0; /* v1: name reused */
			else {
				*errc = dts_unlink_inode(dir, (const char *)body + 24,
							 name_len, flags & 1);
				ret = 0;	/* item errno travels in errc only */
			}
			dts_inode_put_locked(dir);
		}
		up_write(&dtfs_srv.ns_lock);
		break;
	case DTFS_J_RENAME:
		if (blen < 44)
			return -EINVAL;
		flags = get_unaligned_be32(body + 32);
		{
			u32 old_len = get_unaligned_be32(body + 36);
			u32 new_len = get_unaligned_be32(body + 40);

			if (!old_len || old_len > NAME_MAX || !new_len ||
			    new_len > NAME_MAX || blen != 44 + old_len + new_len)
				return -EINVAL;
			down_write(&dtfs_srv.ns_lock);
			dir = dts_inode_get_locked(get_unaligned_be64(body));
			ndir = dts_inode_get_locked(get_unaligned_be64(body + 8));
			if (!dir || !ndir) {
				*errc = -ENOENT;
			} else if (dir->kind != DTS_KIND_DIR ||
				   ndir->kind != DTS_KIND_DIR) {
				*errc = -ENOTDIR;
			} else {
				const char *oname = (const char *)body + 44;
				const char *nname = oname + old_len;
				u64 old_ino = get_unaligned_be64(body + 16);
				u64 new_ino = get_unaligned_be64(body + 24);
				struct dts_dirent *ode =
					dts_dirent_find(dir, oname, old_len);
				struct dts_dirent *nde =
					dts_dirent_find(ndir, nname, new_len);

				if (!ode)
					*errc = v2 ? -ESTALE : 0; /* v1: replayed */
				else if (old_ino && ode->ino != old_ino)
					*errc = v2 ? -ESTALE : 0; /* v1: reused */
				else if ((flags & 2) && new_ino &&
					 (!nde || nde->ino != new_ino))
					*errc = v2 ? -ESTALE : 0; /* v1: ran */
				else {
					*errc = dts_rename_inode(dir, oname, old_len,
								 ndir, nname, new_len,
								 flags);
					ret = 0;	/* item errno travels in errc only */
				}
			}
			if (dir)
				dts_inode_put_locked(dir);
			if (ndir)
				dts_inode_put_locked(ndir);
			up_write(&dtfs_srv.ns_lock);
		}
		break;
	case DTFS_J_LINK:
		if (blen < 20)
			return -EINVAL;
		name_len = get_unaligned_be32(body + 16);
		if (!name_len || name_len > NAME_MAX || blen != 20 + name_len)
			return -EINVAL;
		down_write(&dtfs_srv.ns_lock);
		inode = dts_inode_get_locked(get_unaligned_be64(body + 8));
		dir = dts_inode_get_locked(get_unaligned_be64(body));
		if (!inode || !dir) {
			*errc = -ENOENT;
		} else if (dir->kind != DTS_KIND_DIR) {
			*errc = -ENOTDIR;
		} else {
			struct dts_dirent *de =
				dts_dirent_find(dir, (const char *)body + 20, name_len);

			if (de)
				*errc = de->ino == get_unaligned_be64(body + 8) ?
					0 : (v2 ? -ESTALE : -EEXIST);
			else {
				*errc = dts_link_inode(inode, dir,
						       (const char *)body + 20,
						       name_len);
				ret = 0;	/* item errno travels in errc only */
			}
		}
		if (inode)
			dts_inode_put_locked(inode);
		if (dir)
			dts_inode_put_locked(dir);
		up_write(&dtfs_srv.ns_lock);
		break;
	case DTFS_J_SETATTR:
		ret = dts_journal_setattr(body, blen, errc);
		break;
	case DTFS_J_XATTR_SET:
	case DTFS_J_XATTR_RM:
		ret = dts_journal_xattr(body, blen, type, errc);
		break;
	default:
		return -EINVAL;
	}
	return ret;
}

static int dts_op_journal(struct dts_conn *conn, const struct dtfs_request *req,
			  const u8 *payload, u8 *small, struct dts_reply *rp)
{
	u32 plen = be32_to_cpu(req->payload_len);
	u32 frame_flags = be32_to_cpu(req->flags);
	u32 count, at, i, applied = 0, skip = 0;
	u32 errvec[DTFS_JOURNAL_BIG_ITEMS];
	u8 *copy;
	bool v2 = false;
	u64 frame_epoch = 0, base_seq = 0;
	int ret = 0;

	if (plen < DTFS_JOURNAL_HDR_BYTES) {
		pr_warn_ratelimited("dtfs_srv: journal short plen=%u\n", plen);
		return -EINVAL;
	}
	count = get_unaligned_be32(payload);
	if (!count || count > DTFS_JOURNAL_BIG_ITEMS) {
		pr_warn_ratelimited("dtfs_srv: journal bad count=%u plen=%u\n",
				    count, plen);
		return -EINVAL;
	}
	memset(errvec, 0, sizeof(errvec));
	/* DTFS_CAP_JOURNAL_BIG: frames above DTFS_JOURNAL_MAX_ITEMS are only
	 * built by clients that saw the grant; the server accepts them
	 * unconditionally and the client's downgrade path covers a granting
	 * server that still rejects (never drops records). */
	/* JOURNAL v2 frame generation (G11/H28).  The check runs before any
	 * record touches the namespace: a frame built under a superseded claim
	 * epoch names the previous server generation's ino/dir space, and a
	 * frame whose position no longer matches the dedup watermark cannot
	 * be reconciled.  Both are frame-level outcomes; a full replay is
	 * answered from the errno ring without re-applying anything. */
	if (frame_flags & DTFS_JOURNAL_FLAG_HAS_SEQ) {
		if (frame_flags & ~DTFS_JOURNAL_FLAG_HAS_SEQ)
			return -EINVAL;
		frame_epoch = be64_to_cpu(req->fh);
		base_seq = be64_to_cpu(req->offset);
		if (!frame_epoch || !base_seq)
			return -EINVAL;
		ret = dts_journal_frame_begin(conn->mount_id, frame_epoch,
					      base_seq, count, errvec, &skip);
		if (ret < 0) {
			atomic64_inc(&dtfs_srv.stats.journal_fenced);
			pr_warn_ratelimited("dtfs_srv: journal frame fenced mount=%llu epoch=%llu base=%llu rc=%d\n",
					    conn->mount_id, frame_epoch,
					    base_seq, ret);
			return ret;
		}
		if (ret == 1) {
			/* Full replay: same errno vector, no side effects. */
			pr_info_ratelimited("dtfs_srv: journal frame replay mount=%llu base=%llu count=%u\n",
					    conn->mount_id, base_seq, count);
			put_unaligned_be32(count, conn->buffer);
			for (i = 0; i < count; i++)
				put_unaligned_be32(errvec[i],
						   conn->buffer +
						   DTFS_JOURNAL_HDR_BYTES + i * 4);
			rp->data = conn->buffer;
			rp->len = DTFS_JOURNAL_HDR_BYTES + count * 4;
			return 0;
		}
		v2 = true;
	}
	copy = kvmalloc(plen, GFP_KERNEL);
	if (!copy)
		return -ENOMEM;
	memcpy(copy, payload, plen);
	applied = skip;
	at = DTFS_JOURNAL_HDR_BYTES;
	for (i = 0; i < count; i++) {
		u32 type = 0, blen = 0, errc = 0;

		if (!dtfs_wire_fits(at, DTFS_JOURNAL_REC_HDR, plen)) {
			pr_warn_ratelimited("dtfs_srv: journal hdr overrun i=%u at=%u plen=%u count=%u\n",
					    i, at, plen, count);
			ret = -EINVAL;
			break;
		}
		type = get_unaligned_be32(copy + at);
		blen = get_unaligned_be32(copy + at + 4);
		at += DTFS_JOURNAL_REC_HDR;
		if (!dtfs_wire_fits(at, blen, plen)) {
			pr_warn_ratelimited("dtfs_srv: journal body overrun i=%u at=%u blen=%u plen=%u\n",
					    i, at, blen, plen);
			ret = -EINVAL;
			break;
		}
		if (i < skip) {
			/* Already applied in an earlier attempt whose reply was
			 * lost; keep errvec[i] from dts_journal_frame_begin. */
			at += blen;
			continue;
		}
		{
			int jrc = dts_journal_one(type, copy + at, blen, v2,
						  &errc);

			if (jrc) {
				/* Frame-level only: a well-formed record never
				 * reaches this (item errnos travel in errc). */
				pr_warn_ratelimited("dtfs_srv: journal malformed rec type=%u blen=%u rc=%d\n",
						    type, blen, jrc);
				ret = -EINVAL;
			}
		}
		at += blen;
		errvec[i] = errc;
		applied = i + 1;
		if (v2 && errc == (u32)-EBUSY) {
			/* Transient metadata-budget backpressure: the client
			 * stops at this record and resends the frame from it.
			 * Stop applying here too, and advance the dedup
			 * watermark by the applied prefix only -- advances the
			 * retry to exactly the record that failed.  The ring
			 * must not memoize -EBUSY (it would be replayed
			 * forever after the budget frees). */
			applied = i;
			break;
		}
		if (v2 && errc == (u32)-ESTALE)
			atomic64_inc(&dtfs_srv.stats.journal_conflicts);
		if (ret)
			break;
	}
	kvfree(copy);
	if (ret)
		return ret;
	/* Advance the dedup watermark only for the records newly applied. */
	if (v2 && applied > skip)
		dts_journal_frame_done(conn->mount_id, frame_epoch,
				       base_seq + skip, errvec + skip,
				       applied - skip);
	put_unaligned_be32(count, conn->buffer);
	for (i = 0; i < count; i++)
		put_unaligned_be32(errvec[i],
				   conn->buffer + DTFS_JOURNAL_HDR_BYTES + i * 4);
	atomic64_inc(&dtfs_srv.stats.journal_batches);
	atomic64_add(applied > skip ? applied - skip : 0, &dtfs_srv.stats.journal_items);
	rp->data = conn->buffer;
	rp->len = DTFS_JOURNAL_HDR_BYTES + count * 4;
	return 0;
}

/*
 * META_BATCH(35)：冻结布局见 dtf1_meta.rs / WIRE.md。请求体在 conn->buffer
 * 里，而回包也写到 conn->buffer，先把整个请求拷到临时缓冲再执行，避免覆盖
 * 后续项的 body。回复 = be32 count + 逐项 {be32 errno; be32 len; bytes}；
 * 单项失败不中止后续项。
 */
static int dts_op_meta_batch(struct dts_conn *conn, const struct dtfs_request *req,
			     const u8 *payload, u8 *small, struct dts_reply *rp)
{
	u32 plen = be32_to_cpu(req->payload_len);
	u32 count, bodies_len, pos = 4, i;
	size_t items_bytes;
	u8 *copy;
	int ret = 0;

	if (plen < DTFS_META_HEADER_BYTES)
		return -EINVAL;
	count = get_unaligned_be32(payload);
	bodies_len = get_unaligned_be32(payload + 4);
	if (!count || count > DTFS_META_MAX_ITEMS)
		return -EINVAL;
	items_bytes = (size_t)DTFS_META_HEADER_BYTES +
		      (size_t)count * DTFS_META_ITEM_BYTES;
	if (items_bytes + bodies_len != plen)
		return -EINVAL;
	copy = kvmalloc(plen, GFP_KERNEL);
	if (!copy)
		return -ENOMEM;
	memcpy(copy, payload, plen);
	put_unaligned_be32(count, conn->buffer);
	for (i = 0; i < count; i++) {
		const struct dtfs_meta_item *it =
			(const struct dtfs_meta_item *)(copy + DTFS_META_HEADER_BYTES) + i;
		const u8 *body = copy + items_bytes + get_unaligned_be32((const u8 *)&it->body_off);
		u32 body_len = get_unaligned_be32((const u8 *)&it->body_len);
		u32 body_off = get_unaligned_be32((const u8 *)&it->body_off);
		u32 len = 0;
		u32 errno_be;
		int err;

		if (body_off > bodies_len || body_len > bodies_len - body_off ||
		    it->reserved || it->reserved2 || it->reserved3) {
			err = -EINVAL;
		} else if (it->flags & DTFS_META_SLOT_FLAG) {
			err = -EOPNOTSUPP;
		} else {
			struct dts_reply irp = { .data = NULL, .len = 0 };
			u8 ismall[256];

			err = dts_run_meta_item(conn, it->opcode, it->ino, it->fh,
						it->offset, it->size, it->op_flags,
						body, body_len, ismall, &irp);
			if (!err) {
				if (irp.len > sizeof(ismall) ||
				    (irp.data && irp.data != ismall) ||
				    pos + 8 + irp.len > DTS_PAYLOAD_MAX) {
					err = -E2BIG;
				} else {
					len = irp.len;
					if (len)
						memcpy(conn->buffer + pos + 8,
						       irp.data ? irp.data : ismall, len);
				}
			}
		}
		if (pos + 8 > DTS_PAYLOAD_MAX) {
			ret = -E2BIG;
			break;
		}
		errno_be = err ? (u32)-err : 0;
		if (err)
			len = 0;
		put_unaligned_be32(errno_be, conn->buffer + pos);
		put_unaligned_be32(len, conn->buffer + pos + 4);
		pos += 8 + len;
	}
	kvfree(copy);
	if (ret)
		return ret;
	rp->data = conn->buffer;
	rp->len = pos;
	return 0;
}

/* ---------------- A13 H10 per-epoch accounting ---------------- */

/* Accumulate the maximum of @value into @var (cmpxchg loop; monotonic). */
static void dts_epoch_max(atomic64_t *var, u64 value)
{
	s64 old = atomic64_read(var);

	while (value > (u64)old) {
		s64 prev = atomic64_cmpxchg(var, old, (s64)value);

		if (prev == old)
			break;
		old = prev;
	}
}

/* Fixed errno classes for the frozen dtfs_epoch_block.errno_class[8]. */
static u32 dts_epoch_errno_class(int err)
{
	switch (-err) {
	case EBUSY:
		return 0;
	case EBADF:
		return 1;
	case ENOENT:
		return 2;
	case ENOMEM:
		return 3;
	case EINVAL:
		return 4;
	case EIO:
		return 5;
	case EACCES:
		return 6;
	default:
		return 7;
	}
}

/* One sample into the arbiter's request ring (design §6.2).  The writer
 * publishes the sequence number last, so a reader either sees the whole
 * entry or skips it. */
static void dts_epoch_sample(struct dtfs_epoch_block *blk, u16 opcode,
			     u64 request_id, u64 mount_id, int err, u64 dur_ns,
			     u64 complete_ns)
{
	struct dtfs_req_ring *ring = READ_ONCE(dts_slot.ring);
	struct dtfs_req_sample *s;
	u64 idx;

	if (!ring)
		return;
	idx = atomic64_inc_return(&ring->head) - 1;
	s = &ring->samples[idx & ring->mask];
	WRITE_ONCE(s->seq, 0);
	WRITE_ONCE(s->epoch, blk ? READ_ONCE(blk->epoch) : 0);
	s->request_id = request_id;
	s->mount_id = mount_id;
	s->dur_ns = dur_ns;
	s->complete_ns = complete_ns;
	s->opcode = opcode;
	s->result_errno = err;
	/* Publish sample fields before making non-zero seq visible to readers. */
	smp_wmb();
	WRITE_ONCE(s->seq, idx + 1);
}

void dts_epoch_inflight_begin(void)
{
	struct dtfs_req_ring *ring = READ_ONCE(dts_slot.ring);

	if (ring)
		atomic_inc(&ring->inflight);
}

void dts_epoch_inflight_end(void)
{
	struct dtfs_req_ring *ring = READ_ONCE(dts_slot.ring);

	if (ring)
		atomic_dec(&ring->inflight);
}

/* Account one completed dispatch against the slot's current epoch block and
 * append a ring sample.  With no block/ring attached this is a no-op. */
void dts_epoch_note_request(u16 opcode, u64 request_id, u64 mount_id, int err,
			    u64 dur_ns, u32 payload_len, u32 reply_len)
{
	struct dtfs_epoch_block *blk = READ_ONCE(dts_slot.epoch_blk);
	u64 now = ktime_get_ns();
	u64 last;

	if (blk) {
		atomic64_inc(&blk->requests);
		if (err) {
			atomic64_inc(&blk->errors);
			atomic64_inc(&blk->errno_class[
				dts_epoch_errno_class(err)]);
		}
		if (opcode < ARRAY_SIZE(blk->opcode))
			atomic64_inc(&blk->opcode[opcode]);
		if (!err) {
			switch (opcode) {
			case DTFS_READ:
			case DTFS_READ_BATCH:
				atomic64_add((s64)reply_len, &blk->bytes_read);
				break;
			case DTFS_WRITE:
			case DTFS_WRITE_BATCH:
				atomic64_add((s64)payload_len,
					     &blk->bytes_written);
				break;
			default:
				break;
			}
		}
		dts_epoch_max(&blk->max_request_ns, dur_ns);
		last = READ_ONCE(blk->last_complete_ns);
		if (last && now > last)
			dts_epoch_max(&blk->max_gap_ns, now - last);
		WRITE_ONCE(blk->last_complete_ns, now);
		if (!READ_ONCE(blk->first_request_ns))
			WRITE_ONCE(blk->first_request_ns, now);
	}
	dts_epoch_sample(blk, opcode, request_id, mount_id, err, dur_ns, now);
}

/* Park-window attribution (design §6.3): parked waits are counted in
 * parked_requests/park_wait_ns and never in an epoch's error/latency
 * statistics. */
void dts_epoch_note_park(u64 wait_ns)
{
	struct dtfs_epoch_block *blk = READ_ONCE(dts_slot.epoch_blk);
	u64 now = ktime_get_ns();

	if (!blk)
		return;
	atomic64_inc(&blk->parked_requests);
	atomic64_add((s64)wait_ns, &blk->park_wait_ns);
	if (!READ_ONCE(blk->first_parked_ns))
		WRITE_ONCE(blk->first_parked_ns, now);
	WRITE_ONCE(blk->last_parked_ns, now);
}

/* ---------------- dispatch ---------------- */

/* H15a：非独占 mount 可 OPEN(O_WRONLY) 后走 WRITE_BATCH 逐 item 直写——门禁
 * 必须逐项取得 ino 检查。布局与 dts_op_write_batch 一致；畸形帧按 -EINVAL
 * 拒绝（与处理器同语义，不会发生任何变更）。 */
static int dts_claim_gate_write_batch(struct dts_conn *conn, const u8 *payload,
				      u32 plen)
{
	u32 count, at, i;
	/* Same negotiated ceiling as dts_op_write_batch (T33/T34): a
	 * connection that granted DTFS_CAP_WRITE_FRAME_4M may carry items
	 * above the frozen 1 MiB limit, and this pre-dispatch parse runs
	 * BEFORE the op handler, so it must agree or it rejects the very
	 * frames the handler now accepts (A10 4 MiB arm, server dmesg
	 * op=32 err=-22 plen=4190268 persisted through T33). */
	u32 item_max = (READ_ONCE(conn->caps_granted) &
			DTFS_CAP_WRITE_FRAME_4M) ?
		       DTFS_WRITE_FRAME_MAX : DTFS_MAX_PAYLOAD;
	int err;

	if (plen < DTFS_BATCH_HEADER_BYTES)
		return 0;	/* handler rejects the frame: no mutation */
	count = get_unaligned_be32(payload);
	if (count < 1 || count > DTFS_BATCH_MAX_ITEMS)
		return 0;
	at = DTFS_BATCH_HEADER_BYTES;
	for (i = 0; i < count; i++) {
		u64 ino, fh;
		u32 size;

		if (at + DTFS_BATCH_ITEM_BYTES > plen)
			return -EINVAL;
		ino = get_unaligned_be64(payload + at);
		fh = get_unaligned_be64(payload + at + 8);
		size = get_unaligned_be32(payload + at + 24);
		at += DTFS_BATCH_ITEM_BYTES;
		if (!size || size > item_max || at + size > plen)
			return -EINVAL;
		/* 项可以只带 fh（ino==0）；按句柄解析目标后门禁（H15a 收尾）。 */
		if (!ino)
			ino = dts_handle_ino(fh);
		err = dts_claim_gate(conn->mount_id, ino);
		if (err)
			return err;
		at += size;
	}
	return 0;
}

/* H15a：JOURNAL(J_*) 批量直达命名空间/属性/数据，需按记录布局逐项门禁。
 * 布局与 dts_journal_one 一致（dtf1_proto.h J_* 注释）。处理器顺序应用、
 * 遇畸形记录即停——门禁同样在畸形处停止（该记录及其后都不会生效）。 */
static int dts_claim_gate_journal(struct dts_conn *conn, const u8 *payload,
				  u32 plen)
{
	u32 count, at, i;
	int err = 0;

	if (plen < DTFS_JOURNAL_HDR_BYTES)
		return 0;	/* handler rejects the frame: no mutation */
	count = get_unaligned_be32(payload);
	if (!count || count > DTFS_JOURNAL_BIG_ITEMS)
		return 0;
	at = DTFS_JOURNAL_HDR_BYTES;
	for (i = 0; i < count; i++) {
		const u8 *body;
		u64 g1 = 0, g2 = 0;
		u32 type, blen;

		if (!dtfs_wire_fits(at, DTFS_JOURNAL_REC_HDR, plen))
			return -EINVAL;
		type = get_unaligned_be32(payload + at);
		blen = get_unaligned_be32(payload + at + 4);
		at += DTFS_JOURNAL_REC_HDR;
		if (!dtfs_wire_fits(at, blen, plen))
			return -EINVAL;
		body = payload + at;
		at += blen;
		switch (type) {
		case DTFS_J_CREATE:
		case DTFS_J_UNLINK:
		case DTFS_J_SYMLINK:
			if (blen < 8)
				return -EINVAL;
			g1 = get_unaligned_be64(body);
			break;
		case DTFS_J_LINK:
			if (blen < 8)
				return -EINVAL;
			g1 = get_unaligned_be64(body);
			if (blen >= 16)
				g2 = get_unaligned_be64(body + 8);
			break;
		case DTFS_J_RENAME:
			if (blen < 16)
				return -EINVAL;
			g1 = get_unaligned_be64(body);
			g2 = get_unaligned_be64(body + 8);
			break;
		case DTFS_J_SETATTR:
		case DTFS_J_XATTR_SET:
		case DTFS_J_XATTR_RM:
			if (blen < 8)
				return -EINVAL;
			g1 = get_unaligned_be64(body);
			break;
		default:
			return 0;	/* handler stops here: nothing further applies */
		}
		if (g1 && (err = dts_claim_gate(conn->mount_id, g1)))
			return err;
		if (g2 && (err = dts_claim_gate(conn->mount_id, g2)))
			return err;
	}
	return 0;
}

/* H12: op-level claim gate.  Every mutating opcode whose handler can change
 * namespace content, file data or attributes checks its target(s) against the
 * live exclusive claim roots; reads stay ungated so monitoring and the owning
 * client keep working.  The claim owner's own mount is never denied. */
static int dts_claim_gate_op(struct dts_conn *conn, u16 opcode,
			     const struct dtfs_request *req, const u8 *payload)
{
	u64 t1 = 0, t2 = 0;
	int err;

	if (!dts_claim_enforce())
		return 0;
	switch (opcode) {
	case DTFS_CREATE:
	case DTFS_MKDIR:
	case DTFS_MKNOD:
	case DTFS_TMPFILE:
	case DTFS_CREATE_OPEN:
	case DTFS_SYMLINK:
	case DTFS_UNLINK:
	case DTFS_RMDIR:
	case DTFS_WRITE:
	case DTFS_SETATTR:
	case DTFS_FALLOC:
	case DTFS_XATTR_SET:
	case DTFS_XATTR_REMOVE:
		t1 = be64_to_cpu(req->ino);
		break;	case DTFS_LINK:
	case DTFS_RENAME:
		t1 = be64_to_cpu(req->ino);
		t2 = be64_to_cpu(req->fh);
		break;
	case DTFS_WRITE_BATCH:
		return dts_claim_gate_write_batch(conn, payload,
						  be32_to_cpu(req->payload_len));
	case DTFS_JOURNAL:
		return dts_claim_gate_journal(conn, payload,
					      be32_to_cpu(req->payload_len));
	case DTFS_CLONE:
		t1 = be64_to_cpu(req->ino);
		if (payload && be32_to_cpu(req->payload_len) >=
			       sizeof(struct dtfs_clone_request))
			t2 = get_unaligned_be64(payload);
		break;
	case DTFS_SNAPSHOT:
		/* CLONE writes a new entry into the destination directory and
		 * must respect an exclusive claim there; capture/list/delete
		 * only read the live tree or the detached registry. */
		if (be32_to_cpu(req->flags) != DTFS_SNAP_CLONE)
			return 0;
		t1 = be64_to_cpu(req->ino);
		break;
	default:
		return 0;
	}
	/* H15a 收尾：写类 op 可以只带 fh（ino==0），否则 ino==0 会被门禁放行
	 * 形成绕过；按句柄解析目标 inode。解析不到时处理器会以 EBADF 拒绝，
	 * 不存在变更路径。 */
	if (!t1 && (opcode == DTFS_WRITE || opcode == DTFS_SETATTR ||
		    opcode == DTFS_FALLOC))
		t1 = dts_handle_ino(be64_to_cpu(req->fh));
	err = dts_claim_gate(conn->mount_id, t1);
	if (err)
		return err;
	if (t2)
		return dts_claim_gate(conn->mount_id, t2);
	return 0;
}

static int dts_dispatch(struct dts_conn *conn, struct dtfs_request *req, u8 *small)
{	u16 opcode = be16_to_cpu(req->opcode);
	u64 request_id = be64_to_cpu(req->request_id);
	const u8 *payload = conn->buffer;
	struct dts_reply rp = { .data = NULL, .len = 0 };
	unsigned long start = jiffies;
	/* A13 H10: attribute this request to the epoch and slot that serve
	 * it (design §6.3). */
	u64 t_epoch = ktime_get_ns();
	u32 req_payload = be32_to_cpu(req->payload_len);
	int err, ret;

	dts_epoch_inflight_begin();
	if (opcode < DTFS_OPCODE_MIN || opcode > DTFS_OPCODE_MAX) {
		atomic64_inc(&dtfs_srv.stats.unknown_op);
		ret = dts_send_frame(conn, opcode, request_id, -ENOSYS,
				     NULL, 0);
		dts_epoch_note_request(opcode, request_id, conn->mount_id,
				       -ENOSYS, ktime_get_ns() - t_epoch,
				       req_payload, 0);
		dts_epoch_inflight_end();
		return ret;
	}
	if (opcode != DTFS_AUTH && !conn->authed) {
		ret = dts_send_frame(conn, opcode, request_id, -EACCES,
				     NULL, 0);
		dts_epoch_note_request(opcode, request_id, conn->mount_id,
				       -EACCES, ktime_get_ns() - t_epoch,
				       req_payload, 0);
		dts_epoch_inflight_end();
		return ret;
	}
	atomic64_inc(&dtfs_srv.stats.opcode_count[opcode]);
	/* H12: exclusive-claim gate for mutating ops (no-op while no live
	 * exclusive claim is armed or enforcement is disabled). */
	err = dts_claim_gate_op(conn, opcode, req, payload);
	if (err)
		goto claim_denied;
	switch (opcode) {
	case DTFS_AUTH:
		err = dts_op_auth(conn, req, payload, small, &rp);
		break;
	case DTFS_GETATTR:
		err = dts_op_getattr(conn, req, payload, small, &rp);
		break;
	case DTFS_LOOKUP:
		err = dts_op_lookup(conn, req, payload, small, &rp);
		break;
	case DTFS_LOOKUP_OPEN:
		err = dts_op_lookup_open(conn, req, payload, small, &rp);
		break;
	case DTFS_LOOKUP_BATCH:
		err = dts_op_lookup_batch(conn, req, payload, small, &rp);
		break;
	case DTFS_INO_LEASE:
		err = dts_op_ino_lease(conn, req, payload, small, &rp);
		break;
	case DTFS_JOURNAL:
		err = dts_op_journal(conn, req, payload, small, &rp);
		break;
	case DTFS_USAGE:
		err = dts_op_usage(conn, req, payload, small, &rp);
		break;
	case DTFS_READDIR:
		err = dts_op_readdir(conn, req, payload, small, &rp);
		break;
	case DTFS_READDIR_COOKIE:
		err = dts_op_readdir_cookie(conn, req, payload, small, &rp);
		break;
	case DTFS_MOUNT_PREFETCH:
		err = dts_op_mount_prefetch(conn, req, payload, small, &rp);
		break;
	case DTFS_CREATE:
	case DTFS_MKDIR:
	case DTFS_MKNOD:
		err = dts_op_create(conn, req, payload, small, &rp, opcode);
		break;
	case DTFS_OPEN:
		err = dts_op_open(conn, req, payload, small, &rp);
		break;
	case DTFS_CLOSE:
		err = dts_op_close(conn, req, payload, small, &rp);
		break;
	case DTFS_READ:
		err = dts_op_read(conn, req, payload, small, &rp);
		break;
	case DTFS_WRITE:
		err = dts_op_write(conn, req, payload, small, &rp);
		break;
	case DTFS_SETATTR:
		err = dts_op_setattr(conn, req, payload, small, &rp);
		break;
	case DTFS_UNLINK:
		err = dts_op_unlink(conn, req, payload, small, &rp, false);
		break;
	case DTFS_RMDIR:
		err = dts_op_unlink(conn, req, payload, small, &rp, true);
		break;
	case DTFS_RENAME:
		err = dts_op_rename(conn, req, payload, small, &rp);
		break;
	case DTFS_LINK:
		err = dts_op_link(conn, req, payload, small, &rp);
		break;
	case DTFS_SYMLINK:
		err = dts_op_symlink(conn, req, payload, small, &rp);
		break;
	case DTFS_READLINK:
		err = dts_op_readlink(conn, req, payload, small, &rp);
		break;
	case DTFS_FSYNC:
		/* The kernel store is memory-visible; durable collection is the
		 * Rust control plane's checkpoint job (M5). */
		err = 0;
		atomic64_inc(&dtfs_srv.stats.fsync_ops);
		break;
	case DTFS_STATFS:
		err = dts_op_statfs(conn, req, payload, small, &rp);
		break;
	case DTFS_XATTR_GET:
		err = dts_op_xattr_get(conn, req, payload, small, &rp);
		break;
	case DTFS_XATTR_SET:
		err = dts_op_xattr_set(conn, req, payload, small, &rp);
		break;
	case DTFS_XATTR_LIST:
		err = dts_op_xattr_list(conn, req, payload, small, &rp);
		break;
	case DTFS_XATTR_REMOVE:
		err = dts_op_xattr_remove(conn, req, payload, small, &rp);
		break;
	case DTFS_FALLOC:
		err = dts_op_fallocate(conn, req, payload, small, &rp);
		break;
	case DTFS_LSEEK:
		err = dts_op_lseek(conn, req, payload, small, &rp);
		break;
	case DTFS_HEARTBEAT:
		err = dts_op_heartbeat(conn, req, payload, small, &rp);
		break;
	case DTFS_ENDMOUNT:
		err = dts_op_endmount(conn, req, payload, small, &rp);
		break;
	case DTFS_TMPFILE:
		err = dts_op_tmpfile(conn, req, payload, small, &rp);
		break;
	case DTFS_CREATE_OPEN:
		err = dts_op_create_open(conn, req, payload, small, &rp);
		break;
	case DTFS_CLONE:
		err = dts_op_clone(conn->mount_id, req, payload);
		break;
	case DTFS_SNAPSHOT:
		err = dts_op_snapshot(conn, req, payload, small, &rp);
		break;
	case DTFS_CLAIM:
		err = dts_op_claim(conn, req, payload, small, &rp);
		break;
	case DTFS_CAPS:
		err = dts_op_caps(conn, req, payload, small, &rp);
		break;
	case DTFS_READ_BATCH:
		err = dts_op_read_batch(conn, req, payload, small, &rp);
		break;
	case DTFS_WRITE_BATCH:
		err = dts_op_write_batch(conn, req, payload, small, &rp);
		break;
	case DTFS_META_BATCH:
		err = dts_op_meta_batch(conn, req, payload, small, &rp);
		break;
	default:
		atomic64_inc(&dtfs_srv.stats.unknown_op);
		err = -ENOSYS;
		break;
	}
claim_denied:
	if (err)
		rp.len = 0;
	if (err) {
		atomic64_inc(&dtfs_srv.stats.op_errors);
		/* D1 triage split: per-opcode error counts ride along the existing
		 * errno classification below. */
		if (be16_to_cpu(req->opcode) <= DTFS_OPCODE_MAX)
			atomic64_inc(&dts_opcode_err[be16_to_cpu(req->opcode)]);
		/* 诊断：错误分类的 opcode/errno 现场（ratelimited；LOOKUP/XATTR 的
		 * 负查找是常态，不占用限速预算）。 */
		if (be16_to_cpu(req->opcode) != DTFS_LOOKUP &&
		    be16_to_cpu(req->opcode) != DTFS_LOOKUP_OPEN &&
		    be16_to_cpu(req->opcode) != DTFS_XATTR_GET)
			pr_info_ratelimited("dtfs_srv: op=%u err=%d ino=%llu fh=%llu off=%llu plen=%u\n",
					    be16_to_cpu(req->opcode), err,
					    be64_to_cpu(req->ino), be64_to_cpu(req->fh),
					    be64_to_cpu(req->offset),
					    be32_to_cpu(req->payload_len));
		switch (err) {
		case -EBUSY:
			atomic64_inc(&dtfs_srv.stats.err_ebusy);
			break;
		case -EBADF:
			atomic64_inc(&dtfs_srv.stats.err_ebadf);
			break;
		case -ENOENT:
			atomic64_inc(&dtfs_srv.stats.err_enoent);
			break;
		case -ENOMEM:
			/* D1: ENOMEM should only ever mean a true allocation
			 * failure now; budget exhaustion reports -EBUSY. */
			atomic64_inc(&dtfs_srv.stats.err_enomem);
			break;
		default:
			atomic64_inc(&dtfs_srv.stats.err_other);
			break;
		}
		/* D1 收尾：四类数据面 op 的 opcode×errno 矩阵骨架。 */
		dts_op_errno_count(opcode, err);
	}
	if (time_after(jiffies, start + 2 * HZ))
		pr_warn_ratelimited("dtfs_srv: slow op %u ino=%llu took %ums err=%d\n",
				    opcode, be64_to_cpu(req->ino),
				    jiffies_to_msecs(jiffies - start), err);
	/* Namespace version for MOUNT_PREFETCH replies: one bump per successful
	 * mutation keeps `generation` monotonic across create/unlink/rename. */
	if (!err) {
		switch (opcode) {
		case DTFS_CREATE:
		case DTFS_MKDIR:
		case DTFS_MKNOD:
		case DTFS_UNLINK:
		case DTFS_RMDIR:
		case DTFS_RENAME:
		case DTFS_LINK:
		case DTFS_SYMLINK:
		case DTFS_SETATTR:
		case DTFS_FALLOC:
		case DTFS_TMPFILE:
		case DTFS_CREATE_OPEN:
		case DTFS_WRITE:
		case DTFS_WRITE_BATCH:
		case DTFS_XATTR_SET:
		case DTFS_XATTR_REMOVE:
		case DTFS_CLONE:
		/* SNAPSHOT CLONE copies a subtree into the live namespace; the
		 * other actions touch only the detached registry view.  Bumping
		 * on all of them is monotonic and harmless. */
		case DTFS_SNAPSHOT:
		/* META_BATCH and JOURNAL carry mutations; bump conservatively on success. */
		case DTFS_META_BATCH:
		case DTFS_JOURNAL:
			atomic64_inc(&dtfs_srv.ns_gen);
			break;
		default:
			break;
		}
	}
	ret = dts_send_reply(conn, opcode, request_id, err, &rp);
	dts_epoch_note_request(opcode, request_id, conn->mount_id, err,
			       ktime_get_ns() - t_epoch, req_payload,
			       err ? 0 : rp.len);
	dts_epoch_inflight_end();
	return ret;
}

/* ---------------- connection lifecycle ---------------- */

/* True when the socket itself is terminal: an error (RST), a peer FIN
 * (RCV_SHUTDOWN / TCP_CLOSE_WAIT) or an already closed socket.  Data
 * readiness is NOT included -- a park must keep waiting while the peer
 * merely has bytes queued. */
static bool dts_sk_rx_closed(const struct sock *sk)
{
	u8 state = READ_ONCE(sk->sk_state);

	return READ_ONCE(sk->sk_err) ||
	       (READ_ONCE(sk->sk_shutdown) & RCV_SHUTDOWN) ||
	       state == TCP_CLOSE || state == TCP_CLOSE_WAIT;
}

/* True when recvmsg() has something to report: queued bytes, a socket
 * error (RST), or a terminal peer-close (FIN -> RCV_SHUTDOWN /
 * TCP_CLOSE_WAIT, or an already closed socket).  A recvmsg() on such a
 * socket is what turns the FIN into the 0-return EOF the connection loop
 * releases on.
 *
 * 24.15 B12 left every idle connection pinned (128 conn pins,
 * /sys/module/dtfs_srv/refcnt=128, rmmod EBUSY) after the client module and
 * all mounts were gone.  The receive wait now treats the terminal socket
 * states themselves as events instead of relying only on queued bytes and
 * sk_err: measured on 6.8 a graceful FIN leaves a zero-length skb queued,
 * so the old predicate did wake there, but a consumed/never-queued FIN (or
 * a shutdown seen between the two checks) would have slept through it. */
static bool dts_sk_rx_ready(const struct sock *sk)
{
	return !skb_queue_empty(&sk->sk_receive_queue) || dts_sk_rx_closed(sk);
}

/* A13 H1: park the calling connection thread at a request boundary.  The
 * previous request has completed and the next frame has not been read (a
 * half-received frame stays in conn->rx, byte-exact).  The socket is never
 * shut down or closed here: a park is not a disconnect, so the client sees
 * nothing but a pause.  park_requested is cleared by dts_server_resume();
 * park_stop/kthread_stop abort the wait during module teardown.
 *
 * B12: the wait now also arms on the socket's own wait queue and looks at
 * the socket state, so a peer that closes (FIN/RST) while parked is seen in
 * bounded time instead of sitting out the whole park window.  Returns 1 when
 * the peer closed and the caller must release the connection, 0 when the
 * park ended through the gate (resume/abort) and the loop may proceed. */
static int dts_conn_park(struct dts_conn *conn)
{
	struct sock *sk = conn->sock->sk;
	wait_queue_head_t *wq = sk_sleep(sk);
	DEFINE_WAIT(park_wait);
	DEFINE_WAIT(sock_wait);
	u64 t_park = ktime_get_ns();

	if (conn->rx.mid_frame)
		atomic64_inc(&dtfs_srv.stats.park_mid_frame);
	atomic_inc(&dtfs_srv.parked_conns);
	wake_up_all(&dtfs_srv.park_wake);
	for (;;) {
		if (!atomic_read(&dtfs_srv.park_requested) ||
		    atomic_read(&dtfs_srv.park_stop) ||
		    atomic_read(&dtfs_srv.park_detach) ||
		    kthread_should_stop())
			break;
		/* The gate conditions win: a detach/stop at the same moment as
		 * a peer close must still hand the socket over (detached) or
		 * let dts_server_stop close it, not free it here.  During
		 * handover the socket may already be published to the successor
		 * slot, so never close it early on peer EOF. */
		if (!READ_ONCE(dts_slot.handover) && dts_sk_rx_closed(sk)) {
			if (signal_pending(current))
				flush_signals(current);
			atomic_dec(&dtfs_srv.parked_conns);
			wake_up_all(&dtfs_srv.park_wake);
			dts_epoch_note_park(ktime_get_ns() - t_park);
			return 1;
		}
		prepare_to_wait(&dtfs_srv.park_wake, &park_wait,
				TASK_INTERRUPTIBLE);
		/* Every data arrival, FIN/RST, shutdown and dts_rx_wake_all()
		 * wake this queue; readiness re-checks below decide. */
		prepare_to_wait(wq, &sock_wait, TASK_INTERRUPTIBLE);
		if (!atomic_read(&dtfs_srv.park_requested) ||
		    atomic_read(&dtfs_srv.park_stop) ||
		    atomic_read(&dtfs_srv.park_detach) ||
		    kthread_should_stop() ||
		    (!READ_ONCE(dts_slot.handover) && dts_sk_rx_closed(sk))) {
			finish_wait(&dtfs_srv.park_wake, &park_wait);
			finish_wait(wq, &sock_wait);
			continue;
		}
		schedule();
		finish_wait(&dtfs_srv.park_wake, &park_wait);
		finish_wait(wq, &sock_wait);
		if (signal_pending(current))
			flush_signals(current);
	}
	if (signal_pending(current))
		flush_signals(current);
	atomic_dec(&dtfs_srv.parked_conns);
	wake_up_all(&dtfs_srv.park_wake);
	/* A13 H10: the wait belongs to the handover window, not to an
	 * epoch's error/latency statistics (design §6.3). */
	dts_epoch_note_park(ktime_get_ns() - t_park);
	return 0;
}

static bool dts_conn_release(struct dts_conn *conn)
{
	bool pinned, detached;
	bool last_of_mount = false;
	u64 mount_id;
	long live;

	mutex_lock(&dtfs_srv.conn_lock);
	list_del(&conn->node);
	pinned = conn->pinned;
	conn->pinned = false;
	detached = conn->detached;
	mount_id = READ_ONCE(conn->mount_id);
	if (mount_id && !detached) {
		struct dts_conn *other;

		last_of_mount = true;
		list_for_each_entry(other, &dtfs_srv.conns, node) {
			if (READ_ONCE(other->mount_id) == mount_id) {
				last_of_mount = false;
				break;
			}
		}
	}
	mutex_unlock(&dtfs_srv.conn_lock);
	/* A mount record created by AUTH but never granted a CLAIM has no
	 * client mount behind it: the client's mount(2) only proceeds past
	 * CLAIM on success and tears the attempt down otherwise (its failed
	 * connect disconnects every slot before put_super can send ENDMOUNT).
	 * Reclaim it with its last connection instead of leaving its
	 * fail-closed pin to the 120 s lease -- that residue kept
	 * /sys/module/dtfs_srv/refcnt at 1 and wedged B13 in-window reloads
	 * (24.15, 2026-11-19).  Claimed records are untouched: they only leave
	 * through ENDMOUNT or lease expiry, preserving W7 resurrect. */
	if (last_of_mount)
		dts_mount_reclaim_unclaimed(mount_id);
	atomic64_inc(&dtfs_srv.stats.conn_drops);
	live = atomic64_read(&dtfs_srv.stats.conns_live) - 1;
	/* Stability-first close census: names every server-initiated close
	 * with its cause, the last frame in hand and the live count, so a
	 * window never again shows only a silent peer EOF. */
	pr_info_ratelimited("dtfs_srv: conn close id=%px mount=%llu init=%s reason=%s errno=%d last_op=%u plen=%u live=%lld detached=%d\n",
			    conn, conn->mount_id,
			    conn->close_init < ARRAY_SIZE(dts_conn_close_inits) ?
			    dts_conn_close_inits[conn->close_init] : "?",
			    conn->close_reason < ARRAY_SIZE(dts_conn_close_names) ?
			    dts_conn_close_names[conn->close_reason] : "?",
			    conn->close_errno, conn->last_opcode,
			    conn->last_plen, (long long)live, detached);
	if (!detached) {
		kernel_sock_shutdown(conn->sock, SHUT_RDWR);
		sock_release(conn->sock);
	}
	vfree(conn->buffer);
	kfree(conn);
	/* Decrement conns_live and wake waiters only after every teardown step
	 * finishes; caller drops the module pin atomically on kthread exit. */
	atomic64_dec(&dtfs_srv.stats.conns_live);
	wake_up_all(&dtfs_srv.conn_wait);
	wake_up_all(&dtfs_srv.park_wake);
	return pinned;
}

/* Connection half of the test-only pin waiver (core.c dts_pins_waive). */
void dts_conn_pins_waive(void)
{
	struct dts_conn *conn;

	mutex_lock(&dtfs_srv.conn_lock);
	list_for_each_entry(conn, &dtfs_srv.conns, node) {
		if (conn->pinned) {
			conn->pinned = false;
			module_put(THIS_MODULE);
		}
	}
	mutex_unlock(&dtfs_srv.conn_lock);
}

/* L3 vm-srv 回归：关闭所有现存连接、保留 listener。连接线程各自走
 * dts_conn_release 清理；客户端在各自的当前上下文（用户进程或 kworker）
 * 重连并重发 AUTH，回归据此验证 owner 身份不被改写。仅在 test_hooks=1
 * 时经 /proc/dtfs-srv/drop_conns 暴露。 */
void dts_drop_conns(void)
{
	struct dts_conn *conn;
	int n = 0;

	mutex_lock(&dtfs_srv.conn_lock);
	list_for_each_entry(conn, &dtfs_srv.conns, node) {
		WRITE_ONCE(conn->close_init, DTS_CONN_INIT_DROP_ALL);
		kernel_sock_shutdown(conn->sock, SHUT_RDWR);
		wake_up_interruptible_all(sk_sleep(conn->sock->sk));
		n++;
	}
	mutex_unlock(&dtfs_srv.conn_lock);
	pr_info_ratelimited("dtfs_srv: conn drop-all source=test-hooks conns=%d\n",
			    n);
}

/* B12: a mount record was reclaimed (ENDMOUNT tombstone or lease expiry), so
 * every connection still bound to that mount is an orphan: the client either
 * disconnected it already or will never use it again.  Shut the sockets down
 * and wake their wait queues so the connection threads collect EOF and
 * release their module pins in bounded time -- without this, a connection
 * whose FIN was lost or never sent keeps /sys/module/dtfs_srv/refcnt above
 * zero and rmmod fails forever (24.15 B12: refcnt=128 after the client
 * module and all mounts were gone).
 *
 * Handover windows are exempt: a parked old slot's sockets are mid-transfer
 * (park_requested) and an adopted connection belongs to the successor
 * (dts_server_stop/detach handles those).  The socket pointer is valid while
 * the conn is on the list: dts_conn_release() removes the conn from the list
 * before it shuts the socket down, and both paths hold conn_lock here. */
void dts_conns_drop_mount(u64 mount_id)
{
	struct dts_conn *conn;
	int n = 0;

	if (!mount_id)
		return;
	if (atomic_read(&dtfs_srv.park_requested) ||
	    atomic_read(&dtfs_srv.park_detach) ||
	    atomic_read(&dtfs_srv.park_stop))
		return;
	mutex_lock(&dtfs_srv.conn_lock);
	list_for_each_entry(conn, &dtfs_srv.conns, node) {
		if (READ_ONCE(conn->mount_id) != mount_id)
			continue;
		WRITE_ONCE(conn->close_init, DTS_CONN_INIT_MOUNT_DROP);
		kernel_sock_shutdown(conn->sock, SHUT_RDWR);
		wake_up_interruptible_all(sk_sleep(conn->sock->sk));
		n++;
	}
	mutex_unlock(&dtfs_srv.conn_lock);
	pr_info_ratelimited("dtfs_srv: conn drop-mount mount=%llu conns=%d\n",
			    mount_id, n);
}

/* A13 H1 wake side of the receive wait: nudge every connection thread
 * that sits on its socket wait queue so a park-gate change or teardown is
 * seen without waiting for traffic. */
static void dts_rx_wake_all(void)
{
	struct dts_conn *conn;

	mutex_lock(&dtfs_srv.conn_lock);
	list_for_each_entry(conn, &dtfs_srv.conns, node) {
		if (conn->sock)
			wake_up_interruptible_all(sk_sleep(conn->sock->sk));
	}
	mutex_unlock(&dtfs_srv.conn_lock);
}

/* A13 H1 event-driven receive wait: sleep on the socket's own wait queue,
 * which every data arrival, socket error, peer FIN/RST, shutdown and the
 * explicit dts_rx_wake_all() above wake.  Returns 1 when the park gate or
 * teardown interrupted the wait, 0 when the socket has bytes, an error or
 * a peer close (EOF) to collect.
 *
 * A fixed polling sleep here is not acceptable: the H1 drain used a 20 ms
 * schedule_timeout poll and TCP segmentation hits EAGAIN at the
 * header->payload boundary of nearly every request, so each 4K cold read
 * paid one or two 20 ms sleeps -- ~34 ms per READ, ~29 RPC/s on 24.15
 * (2026-11-18 K4 regression, cross-matrix isolated to this module).  The
 * wait must be event-driven; the park deadline only needs the wake above,
 * not a timer. */
static int dts_rx_wait(struct dts_conn *conn)
{
	struct sock *sk = conn->sock->sk;
	wait_queue_head_t *wq = sk_sleep(sk);
	DEFINE_WAIT(wait);

	for (;;) {
		if (atomic_read(&dtfs_srv.park_requested) ||
		    atomic_read(&dtfs_srv.park_stop) ||
		    atomic_read(&dtfs_srv.park_detach) ||
		    kthread_should_stop())
			return 1;
		if (dts_sk_rx_ready(sk))
			return 0;
		prepare_to_wait(wq, &wait, TASK_INTERRUPTIBLE);
		/* Re-check after enqueueing: a park between the check above
		 * and prepare_to_wait() wakes us through dts_rx_wake_all()
		 * because the waiter is already on the queue. */
		if (atomic_read(&dtfs_srv.park_requested) ||
		    atomic_read(&dtfs_srv.park_stop) ||
		    atomic_read(&dtfs_srv.park_detach) ||
		    kthread_should_stop() ||
		    dts_sk_rx_ready(sk)) {
			finish_wait(wq, &wait);
			continue;
		}
		{
			long timeout = MAX_SCHEDULE_TIMEOUT;

			if (!conn->authed)
				timeout = max_t(long, 1,
					(long)(conn->auth_deadline - jiffies));
			schedule_timeout(timeout);
		}
		finish_wait(wq, &wait);
		if (signal_pending(current))
			flush_signals(current);
	}
}

/* A13 H1 abortable receive: copy up to *have < want bytes into dst, in
 * bounded non-blocking chunks.  Unlike dts_recv_full()'s MSG_WAITALL, this
 * makes the received-byte progress explicit so the park gate can stop the
 * read at any byte without losing or duplicating data.  Returns 0 when the
 * requested span is complete, 1 when the park gate interrupted the read
 * (cursor preserved in *have; not an error), or a negative errno. */
static int dts_recv_abortable(struct dts_conn *conn, void *dst, u32 *have,
			      u32 want)
{
	while (*have < want) {
		struct kvec iov = {
			.iov_base = (u8 *)dst + *have,
			.iov_len = want - *have,
		};
		struct msghdr msg = { };
		int ret;

		ret = kernel_recvmsg(conn->sock, &msg, &iov, 1, want - *have,
				     MSG_DONTWAIT);
		if (ret > 0) {
			atomic64_add(ret, &dtfs_srv.stats.wire_rx_bytes);
			*have += (u32)ret;
			continue;
		}
		if (ret == 0)
			return -ECONNRESET;
		if (ret != -EAGAIN)
			return ret;
		if (!conn->authed &&
		    time_after_eq(jiffies, conn->auth_deadline))
			return -ETIMEDOUT;
		ret = dts_rx_wait(conn);
		if (ret)
			return ret;
	}
	return 0;
}

static int dts_conn_loop(void *arg)
{
	struct dts_conn *conn = arg;
	/* A13 H3: the request header accumulates in the connection's own
	 * cursor buffer, so a park (or a handover) keeps the half-frame
	 * bytes inside the connection state. */
	struct dtfs_request *req = (struct dtfs_request *)conn->rx.head;
	u8 small[512];
	int ret;

	if (dts_conn_nice)
		set_user_nice(current,
			      clamp_t(int, READ_ONCE(dts_conn_nice), -20, 19));
	for (;;) {
		u32 payload_len;

		/* A13 park-before-recv boundary: the previous request is
		 * complete, the next frame has not been read. */
		if (atomic_read(&dtfs_srv.park_requested) && dts_conn_park(conn)) {
			conn->close_reason = DTS_CONN_CLOSE_PARK;
			break;
		}
		if (atomic_read(&dtfs_srv.park_stop) ||
		    atomic_read(&dtfs_srv.park_detach) ||
		    kthread_should_stop()) {
			conn->close_reason = DTS_CONN_CLOSE_PARK;
			break;
		}
		if (!conn->rx.mid_frame) {
			conn->rx.head_have = 0;
			conn->rx.payload_len = 0;
			conn->rx.payload_have = 0;
		}
		conn->rx.mid_frame = true;
		ret = dts_recv_abortable(conn, req, &conn->rx.head_have,
					 sizeof(*req));
		if (ret == 1) {
			if (dts_conn_park(conn)) {
				conn->close_reason = DTS_CONN_CLOSE_PARK;
				break;
			}
			continue;
		}
		if (ret) {
			conn->close_reason =
				ret == -ECONNRESET ? DTS_CONN_CLOSE_PEER_EOF :
				(!conn->authed && ret == -ETIMEDOUT) ?
					DTS_CONN_CLOSE_AUTH_TIMEOUT :
					DTS_CONN_CLOSE_RECV_ERR;
			conn->close_errno = ret;
			break;
		}
		payload_len = be32_to_cpu(req->payload_len);
		conn->last_opcode = be16_to_cpu(req->opcode);
		conn->last_plen = payload_len;
		/* W2 frame gate: 1 MiB is the frozen limit for every frame; a
		 * frame above it is only valid as a WRITE/WRITE_BATCH payload on
		 * a connection that negotiated DTFS_CAP_WRITE_FRAME_4M (the
		 * client never sends one otherwise; an old client cannot). */
		if (be32_to_cpu(req->magic) != DTFS_MAGIC ||
		    be16_to_cpu(req->version) != DTFS_VERSION ||
		    payload_len > DTS_FRAME_MAX ||
		    (payload_len > DTS_PAYLOAD_MAX &&
		     ((conn->last_opcode != DTFS_WRITE &&
		       conn->last_opcode != DTFS_WRITE_BATCH) ||
		      !(conn->caps_granted & DTFS_CAP_WRITE_FRAME_4M)))) {
			atomic64_inc(&dtfs_srv.stats.bad_frame);
			conn->close_reason = DTS_CONN_CLOSE_BAD_FRAME;
			conn->close_errno = payload_len > DTS_FRAME_MAX ?
					    (int)payload_len : 0;
			break;
		}
		conn->rx.payload_len = payload_len;
		if (payload_len) {
			ret = dts_recv_abortable(conn, conn->buffer,
						 &conn->rx.payload_have,
						 payload_len);
			if (ret == 1) {
				if (dts_conn_park(conn)) {
					conn->close_reason = DTS_CONN_CLOSE_PARK;
					break;
				}
				continue;
			}
			if (ret) {
				conn->close_reason =
					ret == -ECONNRESET ?
						DTS_CONN_CLOSE_PEER_EOF :
					(!conn->authed && ret == -ETIMEDOUT) ?
						DTS_CONN_CLOSE_AUTH_TIMEOUT :
						DTS_CONN_CLOSE_RECV_ERR;
				conn->close_errno = ret;
				break;
			}
		}
		conn->rx.mid_frame = false;
		conn->buffer_len = payload_len;
		if (payload_len && !dts_bw_exempt_op(conn->last_opcode))
			dts_host_bw_pace_rx(sizeof(*req) + payload_len,
					    dts_conn_is_loopback(conn));
		/* D10b: attribute any throttle log emitted while serving this
		 * request to its opcode and common target inode. */
		dts_bp_ctx_set(be16_to_cpu(req->opcode), be64_to_cpu(req->ino));
		ret = dts_dispatch(conn, req, small);
		dts_bp_ctx_set(0, 0);
		if (ret) {
			conn->close_reason = DTS_CONN_CLOSE_SERVE_ERR;
			conn->close_errno = ret;
			break;
		}
	}
	if (dts_conn_release(conn))
		module_put_and_kthread_exit(0);
	return 0;
}

static int dts_accept_loop(void *arg)
{
	while (!kthread_should_stop()) {
		struct socket *newsock = NULL;
		struct dts_conn *conn;
		int one = 1;
		int ret;

		dtfs_srv.listener->sk->sk_rcvtimeo = msecs_to_jiffies(20);
		ret = kernel_accept(dtfs_srv.listener, &newsock, 0);
		if (ret == -EAGAIN || ret == -ERESTARTSYS || ret == -EINTR) {
			if (signal_pending(current))
				flush_signals(current);
			continue;
		}
		if (ret) {
			if (kthread_should_stop())
				break;
			pr_warn_ratelimited("dtfs_srv: accept failed: %d\n", ret);
			schedule_timeout_interruptible(msecs_to_jiffies(20));
			if (signal_pending(current))
				flush_signals(current);
			continue;
		}
		if (atomic64_read(&dtfs_srv.stats.conns_live) >= dtfs_srv.conn_limit) {
			pr_info_ratelimited("dtfs_srv: conn reject reason=reject-limit live=%lld limit=%u\n",
					    atomic64_read(&dtfs_srv.stats.conns_live),
					    dtfs_srv.conn_limit);
			kernel_sock_shutdown(newsock, SHUT_RDWR);
			sock_release(newsock);
			continue;
		}
		/* The per-connection frame buffer is transport scratch, bounded by
		 * conn_limit.  It is vmalloc'd at the W2 frame ceiling (4 MiB) so
		 * a negotiated write frame fits, but only the bytes of frames
		 * actually received are backed: an idle connection stays ~1 MiB
		 * resident.  It must NOT come out of the data budget: at max_bytes
		 * the old admission charge made every new connection
		 * un-establishable (the client saw ECONNRESET), even for sessions
		 * that would only read or free space. */
		conn = kzalloc(sizeof(*conn), GFP_KERNEL);
		if (!conn) {
			pr_info_ratelimited("dtfs_srv: conn reject reason=reject-alloc (conn)\n");
			kernel_sock_shutdown(newsock, SHUT_RDWR);
			sock_release(newsock);
			continue;
		}
		conn->buffer = vmalloc(DTS_FRAME_MAX);
		if (!conn->buffer) {
			pr_info_ratelimited("dtfs_srv: conn reject reason=reject-alloc (buffer)\n");
			kfree(conn);
			kernel_sock_shutdown(newsock, SHUT_RDWR);
			sock_release(newsock);
			continue;
		}
		conn->sock = newsock;
		sock_setsockopt(newsock, IPPROTO_TCP, TCP_NODELAY,
				KERNEL_SOCKPTR(&one), sizeof(one));
		/* B12: every wait on a connection must be bounded.  A reply to a
		 * peer that stopped reading otherwise sleeps in kernel_sendmsg()
		 * with the connection's module pin held indefinitely. */
		newsock->sk->sk_sndtimeo =
			msecs_to_jiffies(DTS_CONN_SND_TIMEOUT_MS);
		conn->auth_deadline = jiffies +
			msecs_to_jiffies(DTS_CONN_AUTH_TIMEOUT_MS);
		{
			struct task_struct *t;

			t = kthread_create(dts_conn_loop, conn, "dtfs-srv-conn");
			if (IS_ERR(t)) {
				pr_warn_ratelimited("dtfs_srv: cannot start connection thread\n");
				kernel_sock_shutdown(newsock, SHUT_RDWR);
				sock_release(newsock);
				vfree(conn->buffer);
				kfree(conn);
				continue;
			}
			mutex_lock(&dtfs_srv.conn_lock);
			conn->task = t;
			list_add_tail(&conn->node, &dtfs_srv.conns);
			/* A13 H1: a live connection pins the module (rmmod -> EBUSY);
			 * released in dts_conn_release or by the test-only waiver. */
			__module_get(THIS_MODULE);
			conn->pinned = true;
			atomic64_inc(&dtfs_srv.stats.conns_live);
			atomic64_inc(&dtfs_srv.stats.conns_total);
			mutex_unlock(&dtfs_srv.conn_lock);
			wake_up_process(t);
		}
	}
	return 0;
}

/* start/stop serialize: module exit and the netlink STOP verb may race
 * (round-3 review, pre-existing). */
static DEFINE_MUTEX(dts_srv_lifecycle_lock);

/* A13 H1 park gate.  park() stops accepting and waits, bounded by
 * @timeout_ms, until every live connection thread sits at a request
 * boundary (or has parked mid-frame with its rx cursor preserved).  The
 * listener socket stays open -- its backlog keeps accepting new TCP
 * connections at the kernel level -- and no existing socket is shut down,
 * so the client only ever sees a pause.  Serialized with start/stop; a
 * connection that stays busy past the deadline makes park() return
 * -ETIMEDOUT without touching it (the in-flight request completes
 * normally). */
int dts_server_park(unsigned int timeout_ms)
{
	unsigned long deadline;
	int ret = 0;

	if (!timeout_ms)
		timeout_ms = 5000;
	mutex_lock(&dts_srv_lifecycle_lock);
	if (atomic_read(&dtfs_srv.park_requested)) {
		mutex_unlock(&dts_srv_lifecycle_lock);
		return -EBUSY;
	}
	if (dtfs_srv.accept_task) {
		kthread_stop(dtfs_srv.accept_task);
		dtfs_srv.accept_task = NULL;
	}
	atomic64_inc(&dtfs_srv.stats.park_count);
	atomic_set(&dtfs_srv.park_requested, 1);
	dts_rx_wake_all();
	deadline = jiffies + msecs_to_jiffies(timeout_ms);
	for (;;) {
		if (atomic_read(&dtfs_srv.parked_conns) >=
		    atomic64_read(&dtfs_srv.stats.conns_live))
			break;
		if (time_after_eq(jiffies, deadline)) {
			atomic64_inc(&dtfs_srv.stats.park_timeouts);
			ret = -ETIMEDOUT;
			break;
		}
		wait_event_timeout(dtfs_srv.park_wake,
				   atomic_read(&dtfs_srv.parked_conns) >=
				   atomic64_read(&dtfs_srv.stats.conns_live),
				   msecs_to_jiffies(20));
	}
	mutex_unlock(&dts_srv_lifecycle_lock);
	return ret;
}

void dts_server_resume(void)
{
	mutex_lock(&dts_srv_lifecycle_lock);
	if (!atomic_read(&dtfs_srv.park_requested)) {
		mutex_unlock(&dts_srv_lifecycle_lock);
		return;
	}
	atomic_set(&dtfs_srv.park_requested, 0);
	atomic64_inc(&dtfs_srv.stats.park_resumes);
	wake_up_all(&dtfs_srv.park_wake);
	if (dtfs_srv.listener && !dtfs_srv.accept_task) {
		dtfs_srv.accept_task =
			kthread_run(dts_accept_loop, NULL, "dtfs-srv-accept");
		if (IS_ERR(dtfs_srv.accept_task)) {
			pr_warn("dtfs_srv: accept thread restart failed: %ld\n",
				PTR_ERR(dtfs_srv.accept_task));
			dtfs_srv.accept_task = NULL;
		}
	}
	mutex_unlock(&dts_srv_lifecycle_lock);
}

/* A13 H3 export: capture every live connection's transferable environment.
 * The caller has parked the slot, so each cursor is frozen; the returned
 * pointers stay valid until the slot resumes or retires. */
int dts_conn_env_snapshot(struct dts_conn_env_snap *out, u32 max,
			  u32 *out_count, u32 *out_bytes)
{
	struct dts_conn *conn;
	u32 n = 0;
	u64 bytes = 0;

	if (!out || !out_count || !out_bytes)
		return -EINVAL;
	mutex_lock(&dtfs_srv.conn_lock);
	list_for_each_entry(conn, &dtfs_srv.conns, node) {
		u32 head_have = conn->rx.mid_frame ? conn->rx.head_have : 0;
		u32 payload_len = conn->rx.mid_frame ? conn->rx.payload_len : 0;
		u32 payload_have = conn->rx.mid_frame ? conn->rx.payload_have : 0;
		u64 add = (u64)head_have + (u64)payload_have;

		if (n >= max || check_add_overflow(bytes, add, &bytes) ||
		    bytes > U32_MAX) {
			mutex_unlock(&dtfs_srv.conn_lock);
			return -E2BIG;
		}
		out[n].sock = conn->sock;
		out[n].mount_id = conn->mount_id;
		out[n].uid = conn->uid;
		out[n].authed = conn->authed;
		out[n].caps_granted = READ_ONCE(conn->caps_granted);
		out[n].mid_frame = conn->rx.mid_frame;
		out[n].head_have = head_have;
		out[n].payload_len = payload_len;
		out[n].payload_have = payload_have;
		out[n].head = conn->rx.head;
		out[n].payload = conn->buffer;
		n++;
	}
	mutex_unlock(&dtfs_srv.conn_lock);
	*out_count = n;
	*out_bytes = (u32)bytes;
	return 0;
}

/* A13 H3: create the connection object for a socket adopted from the
 * retiring slot.  @head/@payload carry the parked half-frame bytes (the
 * counts come from the frozen 24-byte rx cursor); the thread is started
 * later by dts_server_activate_adopted() with the gate closed. */
struct dts_conn *dts_conn_adopt(struct socket *sock, u64 mount_id, u32 uid,
				bool authed, u32 caps_granted, bool mid_frame,
				u32 head_have, u32 payload_len,
				u32 payload_have, const u8 *head,
				const u8 *payload)
{
	struct dts_conn *conn;
	int one = 1;

	if (!sock || head_have > sizeof(conn->rx.head) ||
	    payload_len > DTS_FRAME_MAX || payload_have > payload_len)
		return ERR_PTR(-EINVAL);
	conn = kzalloc(sizeof(*conn), GFP_KERNEL);
	if (!conn)
		return ERR_PTR(-ENOMEM);
	conn->buffer = vmalloc(DTS_FRAME_MAX);
	if (!conn->buffer) {
		kfree(conn);
		return ERR_PTR(-ENOMEM);
	}
	conn->sock = sock;
	sock_setsockopt(sock, IPPROTO_TCP, TCP_NODELAY,
			KERNEL_SOCKPTR(&one), sizeof(one));
	sock->sk->sk_sndtimeo = msecs_to_jiffies(DTS_CONN_SND_TIMEOUT_MS);
	conn->mount_id = mount_id;
	conn->uid = uid;
	conn->authed = authed;
	conn->caps_granted = caps_granted;
	/* An unauthenticated connection adopted from the old slot gets a fresh
	 * AUTH window instead of this kernel's jiffies-relative zero. */
	conn->auth_deadline = jiffies +
		msecs_to_jiffies(DTS_CONN_AUTH_TIMEOUT_MS);
	conn->rx.mid_frame = mid_frame;
	conn->rx.head_have = head_have;
	conn->rx.payload_len = payload_len;
	conn->rx.payload_have = payload_have;
	if (payload_len)
		memset(conn->buffer, 0, payload_len);
	if (head_have)
		memcpy(conn->rx.head, head, head_have);
	if (payload_have)
		memcpy(conn->buffer, payload, payload_have);
	mutex_lock(&dtfs_srv.conn_lock);
	list_add_tail(&conn->node, &dtfs_srv.conns);
	__module_get(THIS_MODULE);
	conn->pinned = true;
	atomic64_inc(&dtfs_srv.stats.conns_live);
	atomic64_inc(&dtfs_srv.stats.conns_total);
	mutex_unlock(&dtfs_srv.conn_lock);
	return conn;
}

/* A13 H3 activate: start the adopted connection threads and the accept
 * thread on the adopted listener with the dispatch gate CLOSED.  Every
 * thread parks at its loop top before reading the next frame; COMMIT opens
 * the gate. */
int dts_server_activate_adopted(void)
{
	struct dts_conn *conn;
	int ret = 0;

	atomic_set(&dtfs_srv.park_requested, 1);
	wake_up_all(&dtfs_srv.park_wake);
	mutex_lock(&dtfs_srv.conn_lock);
	list_for_each_entry(conn, &dtfs_srv.conns, node) {
		struct task_struct *t;

		if (conn->task)
			continue;
		t = kthread_create(dts_conn_loop, conn, "dtfs-srv-conn");
		if (IS_ERR(t)) {
			ret = PTR_ERR(t);
			break;
		}
		conn->task = t;
		wake_up_process(t);
	}
	mutex_unlock(&dtfs_srv.conn_lock);
	if (!ret && dtfs_srv.listener && !dtfs_srv.accept_task) {
		dtfs_srv.accept_task = kthread_run(dts_accept_loop, NULL,
						   "dtfs-srv-accept");
		if (IS_ERR(dtfs_srv.accept_task)) {
			ret = PTR_ERR(dtfs_srv.accept_task);
			dtfs_srv.accept_task = NULL;
		}
	}
	return ret;
}

/* A13 H3 COMMIT: open the dispatch gate; this slot is the only server. */
void dts_server_open_gate(void)
{
	atomic_set(&dtfs_srv.park_requested, 0);
	wake_up_all(&dtfs_srv.park_wake);
}

/* A13 H3 detach-only retire: park (bounded), detach the listener and every
 * connection WITHOUT shutting any socket down or closing it (the successor
 * slot owns them now), then let the parked threads exit.  release() frees
 * only the local connection structures for detached conns. */
void dts_server_detach_all(void)
{
	LIST_HEAD(orphans);
	struct dts_conn *conn, *tmp;

	/* Drop any adopted connections whose kthreads were never started
	 * (e.g. adopt_env/activate rollback) before parking running threads. */
	mutex_lock(&dtfs_srv.conn_lock);
	list_for_each_entry_safe(conn, tmp, &dtfs_srv.conns, node) {
		if (!conn->task) {
			conn->detached = true;
			list_move_tail(&conn->node, &orphans);
		}
	}
	mutex_unlock(&dtfs_srv.conn_lock);
	list_for_each_entry_safe(conn, tmp, &orphans, node) {
		bool pinned = conn->pinned;

		conn->pinned = false;
		list_del(&conn->node);
		vfree(conn->buffer);
		kfree(conn);
		atomic64_dec(&dtfs_srv.stats.conns_live);
		if (pinned)
			module_put(THIS_MODULE);
	}

	dts_server_park(5000);
	mutex_lock(&dts_srv_lifecycle_lock);
	if (dtfs_srv.accept_task) {
		kthread_stop(dtfs_srv.accept_task);
		dtfs_srv.accept_task = NULL;
	}
	dtfs_srv.listener = NULL;
	mutex_unlock(&dts_srv_lifecycle_lock);
	mutex_lock(&dtfs_srv.conn_lock);
	list_for_each_entry(conn, &dtfs_srv.conns, node)
		conn->detached = true;
	mutex_unlock(&dtfs_srv.conn_lock);
	atomic_set(&dtfs_srv.park_detach, 1);
	wake_up_all(&dtfs_srv.park_wake);
	dts_rx_wake_all();
	wait_event_timeout(dtfs_srv.conn_wait,
			   atomic64_read(&dtfs_srv.stats.conns_live) == 0,
			   msecs_to_jiffies(5000));
}

int dts_server_start(void)
{
	return dts_server_start_ex(dts_param_port, dts_param_bind_addr);
}

int dts_server_start_ex(unsigned int port, const char *bind_addr)
{
	struct sockaddr_in addr;
	struct socket *sock;
	int one = 1;
	int ret;

	mutex_lock(&dts_srv_lifecycle_lock);
	if (dtfs_srv.listener || dtfs_srv.accept_task) {
		mutex_unlock(&dts_srv_lifecycle_lock);
		return -EALREADY;
	}
	/* A13 H1: a fresh start is never parked; a prior STOP may have left
	 * the park-abort flag set. */
	atomic_set(&dtfs_srv.park_stop, 0);
	atomic_set(&dtfs_srv.park_requested, 0);
	atomic_set(&dtfs_srv.park_detach, 0);
	if (!port) {
		pr_info("dtfs_srv: listener disabled (port=0)\n");
		mutex_unlock(&dts_srv_lifecycle_lock);
		return 0;
	}
	memset(&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_port = htons((u16)port);
	if (in4_pton(bind_addr ? bind_addr : "127.0.0.1",
		     -1, (u8 *)&addr.sin_addr.s_addr, -1, NULL) != 1) {
		pr_err("dtfs_srv: invalid bind_addr\n");
		mutex_unlock(&dts_srv_lifecycle_lock);
		return -EINVAL;
	}
	ret = sock_create_kern(&init_net, AF_INET, SOCK_STREAM, IPPROTO_TCP,
			       &sock);
	if (ret) {
		mutex_unlock(&dts_srv_lifecycle_lock);
		return ret;
	}
	sock_setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, KERNEL_SOCKPTR(&one),
			sizeof(one));
	ret = kernel_bind(sock, (struct sockaddr *)&addr, sizeof(addr));
	if (ret)
		goto fail;
	ret = kernel_listen(sock, clamp_val(dtfs_srv.conn_limit, 128U, 4096U));
	if (ret)
		goto fail;
	/* Allocate the hot sketch only once the listener is fully set up, and
	 * free it on the remaining failure path below (round-2 review, #8). */
	ret = dts_hot_start();
	if (ret)
		goto fail;
	dtfs_srv.listener = sock;
	dtfs_srv.accept_task = kthread_run(dts_accept_loop, NULL, "dtfs-srv-accept");
	if (IS_ERR(dtfs_srv.accept_task)) {
		ret = PTR_ERR(dtfs_srv.accept_task);
		dtfs_srv.accept_task = NULL;
		dtfs_srv.listener = NULL;
		goto fail;
	}
	pr_info("dtfs_srv: listening on %s:%u\n",
		bind_addr ? bind_addr : "127.0.0.1", port);
	mutex_unlock(&dts_srv_lifecycle_lock);
	return 0;
fail:
	dts_hot_stop();
	sock_release(sock);
	mutex_unlock(&dts_srv_lifecycle_lock);
	return ret;
}

void dts_server_stop(void)
{
	struct dts_conn *conn;

	/* Serialize concurrent stops (module exit vs netlink STOP): the body is
	 * idempotent, the lock removes the double-kthread_stop / double-free
	 * window (round-3 review, pre-existing). */
	mutex_lock(&dts_srv_lifecycle_lock);
	/* A13 H1: release parked connection threads before shutting sockets
	 * down -- a parked thread waits on park_wake, not on the socket. */
	atomic_set(&dtfs_srv.park_stop, 1);
	atomic_set(&dtfs_srv.park_requested, 0);
	wake_up_all(&dtfs_srv.park_wake);
	dts_rx_wake_all();
	if (dtfs_srv.accept_task) {
		kthread_stop(dtfs_srv.accept_task);
		dtfs_srv.accept_task = NULL;
	}
	if (dtfs_srv.listener) {
		kernel_sock_shutdown(dtfs_srv.listener, SHUT_RDWR);
		sock_release(dtfs_srv.listener);
		dtfs_srv.listener = NULL;
	}
	mutex_lock(&dtfs_srv.conn_lock);
	list_for_each_entry(conn, &dtfs_srv.conns, node) {
		WRITE_ONCE(conn->close_init, DTS_CONN_INIT_SERVER_STOP);
		kernel_sock_shutdown(conn->sock, SHUT_RDWR);
		wake_up_interruptible_all(sk_sleep(conn->sock->sk));
	}
	mutex_unlock(&dtfs_srv.conn_lock);
	pr_info_ratelimited("dtfs_srv: conn drop-all source=server-stop\n");
	wait_event_timeout(dtfs_srv.conn_wait,
			   atomic64_read(&dtfs_srv.stats.conns_live) == 0,
			   msecs_to_jiffies(5000));
	if (atomic64_read(&dtfs_srv.stats.conns_live))
		wait_event(dtfs_srv.conn_wait,
			   atomic64_read(&dtfs_srv.stats.conns_live) == 0);
	dts_pf_registry_drain();
	dts_hot_stop();
	mutex_unlock(&dts_srv_lifecycle_lock);
}
