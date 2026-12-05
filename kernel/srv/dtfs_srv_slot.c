// SPDX-License-Identifier: GPL-2.0-only
/*
 * DTFS hot-upgrade managed-slot engine (A13 H3).  Implements the slot side
 * of the frozen ops ABI (dtfs_srv_abi.h): probe/start/park/drain_done/
 * export_state/import_state/adopt_env/activate/commit/abort_import/resume/
 * retire/status.
 *
 * A module that finds the arbiter's exported dtfs_core_ops_v1 symbol at
 * init time registers itself and waits to be driven; without the symbol it
 * cold-starts standalone exactly as before (the same canonical build is
 * both).  In managed mode the arbiter owns the configuration and the
 * credential material (auth_token points into arbiter memory that outlives
 * every slot module).
 *
 * H3 scope notes:
 *  - the state stream carries the transferable environment inline: the
 *    HANDOVER_ENV record (published listener/socket tokens + every
 *    connection's frozen rx cursor and half-frame bytes) rides between
 *    STATS and END and is located by dts_state_find_handover_env();
 *  - adopt_env() takes the listener token only; the conn tokens and bytes
 *    come from the stream stashed during import_state();
 *  - aborts are coarse in H3: a slot that already imported state tears its
 *    own FS objects down (it cannot cheaply unbuild a namespace) and is
 *    re-registrable only by reload; abort injection is H7 work.
 */
#include <linux/delay.h>
#include <linux/kthread.h>
#include <linux/module.h>
#include <linux/net.h>
#include <linux/overflow.h>
#include <linux/slab.h>
#include <linux/utsname.h>
#include <linux/vmalloc.h>
#include <net/sock.h>

#include "dtfs_srv.h"
#include "dtfs_srv_abi.h"
#include "dtfs_srv_arbiter.h"
#include "dtfs_srv_control.h"
#include "dtfs_srv_export.h"
#include "dtfs_srv_state.h"


struct dts_slot_state dts_slot;

/* A13 H8 stall injection (test only): make the numbered handover stage
 * sleep up to inject_stall_ms and then time out, so the arbiter's bounded
 * abort path can be exercised.  Stage numbers match the arbiter's
 * inject_stage hook: 2 park, 3 drain, 4 export, 5 import, 6 ready (adopt/
 * activate), 7 commit.  0 = off.  Test-only; production loads 0. */
static unsigned int dts_inject_stall_stage;
static unsigned int dts_inject_stall_ms = 500;
module_param_named(inject_stall_stage, dts_inject_stall_stage, uint, 0644);
MODULE_PARM_DESC(inject_stall_stage,
		 "test-only: sleep and time out this handover stage (0 off, 2 park, 3 drain, 4 export, 5 import, 6 ready, 7 commit)");
module_param_named(inject_stall_ms, dts_inject_stall_ms, uint, 0644);
MODULE_PARM_DESC(inject_stall_ms,
		 "test-only: bounded stall injected by inject_stall_stage (default 500 ms)");

/* A13 H8 auxiliary slot-side progress watchdog: when non-zero, export_state
 * checks this budget at every record batch and returns -ETIMEDOUT when the
 * stage stops making progress for that long.  0 = off (default): the arbiter
 * budget remains the enforcement point. */
static unsigned int dts_stage_timeout_ms;
module_param_named(stage_timeout_ms, dts_stage_timeout_ms, uint, 0644);
MODULE_PARM_DESC(stage_timeout_ms,
		 "slot-side export progress watchdog budget in ms (0 = off)");

#define DTS_INJ_PARK 2U
#define DTS_INJ_DRAIN 3U
#define DTS_INJ_EXPORT 4U
#define DTS_INJ_IMPORT 5U
#define DTS_INJ_READY 6U
#define DTS_INJ_COMMIT 7U

/* Bounded stall injection for one stage: sleep at most @budget_ms (when the
 * caller has a deadline) and report a timeout.  Returns 0 when this stage is
 * not injected. */
static int dts_slot_inject_stall(u32 stage, unsigned int budget_ms)
{
	unsigned int ms;

	if (READ_ONCE(dts_inject_stall_stage) != stage)
		return 0;
	ms = READ_ONCE(dts_inject_stall_ms);
	if (budget_ms && budget_ms < ms)
		ms = budget_ms;
	if (ms)
		msleep(ms);
	pr_info("dtfs_srv(%s): injected stall %ums at stage %u\n",
		THIS_MODULE->name, ms, stage);
	return -ETIMEDOUT;
}

/* Attach the arbiter's per-epoch counter block and request sample ring
 * (ABI minor >= 2).  Called when this slot starts serving under @epoch. */
static void dts_slot_attach_counters(u64 epoch)
{
	struct dtfs_arbiter_ops_v1 *core = dts_slot.core;

	dts_slot.epoch_blk = NULL;
	dts_slot.ring = NULL;
	if (!core || core->abi_minor < 2)
		return;
	if (core->epoch_block)
		dts_slot.epoch_blk = core->epoch_block(epoch);
	if (core->request_ring)
		dts_slot.ring = core->request_ring();
}

static u32 dts_slot_cursor_le32(const u8 *p)
{
	return (u32)p[0] | (u32)p[1] << 8 | (u32)p[2] << 16 |
	       (u32)p[3] << 24;
}

static void dts_slot_cursor_put32(u8 *p, u32 v)
{
	p[0] = v;
	p[1] = v >> 8;
	p[2] = v >> 16;
	p[3] = v >> 24;
}

/* The A and B slot modules are linked from the same object files, so
 * KBUILD_MODNAME is baked to "dtfs_srv" in all of them; the runtime module
 * name (THIS_MODULE->name) is the only per-module identity. */
static const char *dts_slot_modname(void)
{
	return THIS_MODULE->name;
}

static void dts_slot_build_id(char *out, size_t cap)
{
	char tmp[192];

	snprintf(tmp, sizeof(tmp), "%s:%s:%s", dts_slot_modname(),
		 utsname()->release, THIS_MODULE->srcversion);
	strscpy(out, tmp, cap);
}

/* ------------------------------------------------------------- probe */

static int dts_slot_probe(struct dtfs_slot_config *cfg)
{
	if (!cfg)
		return -EINVAL;
	/* Offline record-codec sanity: the frozen env layout the stream
	 * relies on must be what this build thinks it is. */
	if (sizeof(struct dtfs_slot_conn_env) != 56 ||
	    sizeof(struct dtfs_state_handover_env) != 32)
		return -EPROTO;
	return 0;
}

/* ------------------------------------------------------------- start */

static int dts_slot_start(struct dtfs_slot_config *cfg, u64 epoch)
{
	int ret;

	if (!cfg)
		return -EINVAL;
	if (dts_slot.state != DTFS_SLOT_STATE_COLD)
		return -EBUSY;
	/* The credential material is arbiter-owned memory that outlives
	 * this module; it is never logged or exported. */
	if (cfg->auth_token)
		dts_param_auth_token = (char *)cfg->auth_token;
	if (cfg->max_conns)
		dtfs_srv.conn_limit = clamp_val(cfg->max_conns, 1U, DTS_MAX_CONNS_MAX);
	if (cfg->max_bytes)
		dtfs_srv.cap_bytes = cfg->max_bytes;
	/* The frozen dtfs_slot_config carries no listener port (ABI v1 gap,
	 * recorded in the design landing note): the orchestrator passes the
	 * port/bind through the slot's own module parameters, identical to
	 * the value the arbiter was configured with. */
	ret = dts_server_start_ex(dts_param_port, dts_param_bind_addr);
	if (ret)
		return ret;
	/* A13 exporter continuity: this activation epoch is the kernel export
	 * epoch id stamped into EPOCH.aux (a successor that imports exporter
	 * state keeps the inherited id instead). */
	dts_export_set_epoch(epoch);
	/* The export device follows the serving slot (the arbiter owns the
	 * rest of the control plane); a cold-started managed slot publishes
	 * it now so publishers can attach before the first handover. */
	ret = dts_control_dev_register();
	if (ret) {
		dts_server_stop();
		return ret;
	}
	dts_slot.epoch = epoch;
	dts_slot.state = DTFS_SLOT_STATE_ACTIVE;
	dts_slot.imported = false;
	dts_slot.adopted = false;
	dts_slot_attach_counters(epoch);
	pr_info("dtfs_srv(%s): managed start on port %u epoch %llu\n",
		dts_slot_modname(), dts_param_port, (unsigned long long)epoch);
	return 0;
}

/* -------------------------------------------------------- park/drain */

static int dts_slot_park(u64 deadline_ms)
{
	unsigned int deadline = deadline_ms > U32_MAX ? U32_MAX :
				(unsigned int)deadline_ms;
	int ret;

	ret = dts_slot_inject_stall(DTS_INJ_PARK, deadline);
	if (ret)
		return ret;
	WRITE_ONCE(dts_slot.handover, true);
	ret = dts_server_park(deadline);
	if (ret)
		return ret;
	/* The export device moves with the active slot: drop it before the
	 * successor's activate() publishes the same node with the imported
	 * exporter state.  Open fds stay pinned to this module until close. */
	dts_control_dev_unregister();
	dts_slot.state = DTFS_SLOT_STATE_PARKED;
	return 0;
}

static int dts_slot_drain_done(void)
{
	if (dts_slot_inject_stall(DTS_INJ_DRAIN, 0))
		return -ETIMEDOUT;
	if (atomic_read(&dtfs_srv.parked_conns) <
	    atomic64_read(&dtfs_srv.stats.conns_live))
		return -EBUSY;
	return 0;
}

/* ------------------------------------------------------ export_state */

/* Build the HANDOVER_ENV record body: publish the listener and every live
 * connection socket as arbiter handle tokens, then the frozen conn_env
 * array plus each connection's half-frame bytes.  Requires the slot to be
 * parked (callers arrive through park()), so every rx cursor is frozen. */
static int dts_slot_build_env(u8 **out_buf, u32 *out_len)
{
	struct dts_conn_env_snap *snaps;
	struct dtfs_state_handover_env *h;
	struct dtfs_slot_conn_env *ce;
	u32 count = 0, bytes = 0, i, total;
	u64 total64;
	u64 listener_token = 0;
	u8 *buf, *p;
	int ret;

	if (dtfs_srv.listener) {
		ret = dts_slot.core->handle_publish(DTFS_ABI_HANDLE_SOCKET,
						    dtfs_srv.listener, 0,
						    &listener_token);
		if (ret)
			return ret;
	}
	snaps = kvmalloc(array_size(dtfs_srv.conn_limit, sizeof(*snaps)),
			 GFP_KERNEL);
	if (!snaps)
		return -ENOMEM;
	ret = dts_conn_env_snapshot(snaps, dtfs_srv.conn_limit, &count,
				    &bytes);
	if (ret)
		goto out_free;
	if (check_add_overflow((u64)sizeof(*h), (u64)count * sizeof(*ce),
			       &total64) ||
	    check_add_overflow(total64, (u64)bytes, &total64) ||
	    total64 > U32_MAX) {
		ret = -E2BIG;
		goto out_free;
	}
	total = (u32)total64;
	buf = kvzalloc(total, GFP_KERNEL);
	if (!buf) {
		ret = -ENOMEM;
		goto out_free;
	}
	h = (struct dtfs_state_handover_env *)buf;
	h->listener_token = listener_token;
	h->served_epoch = dts_slot.epoch;
	h->conn_count = count;
	h->bytes_len = bytes;
	ce = (struct dtfs_slot_conn_env *)(h + 1);
	p = (u8 *)ce + (size_t)count * sizeof(*ce);
	for (i = 0; i < count; i++) {
		u32 phase;

		ret = dts_slot.core->handle_publish(DTFS_ABI_HANDLE_SOCKET,
						    snaps[i].sock, 0, &ce[i].sock_token);
		if (ret) {
			kvfree(buf);
			goto out_free;
		}
		ce[i].mount_id = snaps[i].mount_id;
		ce[i].uid = snaps[i].uid;
		ce[i].flags = snaps[i].authed ? DTFS_ABI_CONN_F_AUTHED : 0;
		if (!snaps[i].mid_frame)
			phase = DTFS_ABI_RX_PHASE_IDLE;
		else if (snaps[i].payload_len)
			phase = DTFS_ABI_RX_PHASE_PAYLOAD;
		else
			phase = DTFS_ABI_RX_PHASE_HEADER;
		dts_slot_cursor_put32(ce[i].rx_cursor, phase);
		dts_slot_cursor_put32(ce[i].rx_cursor + 4,
				      snaps[i].mid_frame ? snaps[i].head_have : 0);
		dts_slot_cursor_put32(ce[i].rx_cursor + 8,
				      snaps[i].mid_frame ? snaps[i].payload_len : 0);
		dts_slot_cursor_put32(ce[i].rx_cursor + 12,
				      snaps[i].mid_frame ? snaps[i].payload_have : 0);
		dts_slot_cursor_put32(ce[i].rx_cursor + 16,
				      snaps[i].caps_granted);
		dts_slot_cursor_put32(ce[i].rx_cursor + 20, 0);
		if (snaps[i].mid_frame && snaps[i].head_have) {
			memcpy(p, snaps[i].head, snaps[i].head_have);
			p += snaps[i].head_have;
		}
		if (snaps[i].mid_frame && snaps[i].payload_have) {
			memcpy(p, snaps[i].payload, snaps[i].payload_have);
			p += snaps[i].payload_have;
		}
	}
	kvfree(snaps);
	*out_buf = buf;
	*out_len = total;
	return 0;
out_free:
	kvfree(snaps);
	return ret;
}

struct dts_slot_emit_ctx {
	u64 blob;
	dtfs_slot_progress_cb progress;
	u64 start_ns;		/* A13 H8 progress watchdog origin */
	u64 last_ns;		/* last successful append */
};

static int dts_slot_emit_blob(void *ctx, const void *buf, u32 len)
{
	struct dts_slot_emit_ctx *c = ctx;
	unsigned int budget = READ_ONCE(dts_stage_timeout_ms);
	u64 now = ktime_get_ns();
	int ret;

	/* Auxiliary in-slot watchdog (design §4.7): if a batch has not
	 * completed within the budget, fail the stage so the arbiter's abort
	 * path runs instead of the freeze silently stretching. */
	if (budget && now - c->last_ns > (u64)budget * NSEC_PER_MSEC) {
		pr_warn("dtfs_srv(%s): export made no progress for %ums\n",
			THIS_MODULE->name, budget);
		return -ETIMEDOUT;
	}
	ret = dts_slot.core->blob_append(c->blob, buf, len);
	if (!ret) {
		c->last_ns = now;
		if (c->progress)
			c->progress(DTFS_HANDOVER_EXPORTED, len, len);
	}
	return ret;
}

static int dts_slot_export_state(u64 blob, dtfs_slot_progress_cb progress)
{
	struct dts_slot_emit_ctx ctx = {
		.blob = blob,
		.progress = progress,
	};
	struct dts_state_extra extra;
	u8 *envbuf = NULL;
	u32 envlen = 0;
	int ret;

	if (!dts_slot.core)
		return -ENODEV;
	ret = dts_slot_inject_stall(DTS_INJ_EXPORT, 0);
	if (ret)
		return ret;
	ctx.start_ns = ktime_get_ns();
	ctx.last_ns = ctx.start_ns;
	if (dts_slot.handover) {
		ret = dts_slot_build_env(&envbuf, &envlen);
		if (ret)
			return ret;
		memset(&extra, 0, sizeof(extra));
		extra.type = DTFS_SRV_REC_HANDOVER_ENV;
		extra.flags = DTFS_SRV_REC_F_OPTIONAL;
		extra.len = envlen;
		extra.payload = envbuf;
	}
	ret = dts_state_export_ext(dts_slot_emit_blob, &ctx, dts_slot.epoch,
				   dts_slot.handover ? &extra : NULL);
	kvfree(envbuf);
	if (!ret && progress)
		progress(DTFS_HANDOVER_EXPORTED, 1, 1);
	return ret;
}

/* ------------------------------------------------------ import_state */

static void dts_slot_drop_pending(void)
{
	kvfree(dts_slot.pending_blob);
	dts_slot.pending_blob = NULL;
	dts_slot.pending_len = 0;
	dts_slot.pending_listener_token = 0;
	dts_slot.pending_conn_count = 0;
	dts_slot.pending_conn_envs = NULL;
	dts_slot.pending_conn_bytes = NULL;
	dts_slot.pending_conn_bytes_len = 0;
}

static int dts_slot_import_state(u64 blob)
{
	u64 blen;
	u8 *buf;
	const void *payload;
	const struct dtfs_state_handover_env *h;
	const struct dtfs_slot_conn_env *ce;
	const u8 *bytes;
	u64 left;
	u32 plen, i;
	int ret;

	if (!dts_slot.core)
		return -ENODEV;
	ret = dts_slot_inject_stall(DTS_INJ_IMPORT, 0);
	if (ret)
		return ret;
	if (dts_slot.pending_blob)
		return -EBUSY;
	ret = dts_slot.core->blob_len(blob, &blen);
	if (ret)
		return ret;
	if (!blen || blen > U32_MAX)
		return -E2BIG;
	buf = kvzalloc(blen, GFP_KERNEL | __GFP_NOWARN);
	if (!buf)
		buf = vmalloc(blen);
	if (!buf)
		return -ENOMEM;
	ret = dts_slot.core->blob_read(blob, 0, buf, (u32)blen);
	if (ret)
		goto out_free;
	ret = dts_state_import(buf, (u32)blen);
	if (ret)
		goto out_free;
	/* The FS state now exists in this slot; abort_import() must tear it
	 * down (it cannot cheaply unbuild a namespace). */
	dts_slot.imported = true;
	ret = dts_state_find_handover_env(buf, (u32)blen, &payload, &plen);
	if (ret == -ENOENT) {
		kvfree(buf);
		return 0;
	}
	if (ret)
		goto out_free;
	h = payload;
	ce = (const struct dtfs_slot_conn_env *)(h + 1);
	bytes = (const u8 *)(ce + h->conn_count);
	left = h->bytes_len;
	for (i = 0; i < h->conn_count; i++) {
		u32 head_have = dts_slot_cursor_le32(ce[i].rx_cursor + 4);
		u32 payload_have = dts_slot_cursor_le32(ce[i].rx_cursor + 12);
		u64 need;

		if (!ce[i].sock_token ||
		    check_add_overflow((u64)head_have, (u64)payload_have, &need) ||
		    need > left) {
			ret = -EPROTO;
			goto out_free;
		}
		left -= (u32)need;
	}
	if (left) {
		ret = -EPROTO;
		goto out_free;
	}
	dts_slot.pending_blob = buf;
	dts_slot.pending_len = (u32)blen;
	dts_slot.pending_listener_token = h->listener_token;
	dts_slot.pending_conn_count = h->conn_count;
	dts_slot.pending_conn_envs = ce;
	dts_slot.pending_conn_bytes = bytes;
	dts_slot.pending_conn_bytes_len = h->bytes_len;
	return 0;
out_free:
	kvfree(buf);
	return ret;
}

/* ---------------------------------------------------------- adopt_env */

static int dts_slot_adopt_env(struct dtfs_slot_env *env)
{
	struct socket *sock;
	const u8 *p;
	u32 len, i;
	int ret = 0;

	if (!env || !dts_slot.pending_blob)
		return -EPROTO;
	if (env->conn_count != dts_slot.pending_conn_count)
		return -EPROTO;
	if (env->listener_token) {
		sock = dts_slot.core->handle_take(env->listener_token,
						  DTFS_ABI_HANDLE_SOCKET, &len);
		if (!sock)
			return -EINVAL;
		if (dtfs_srv.listener) {
			dts_slot.core->handle_put(env->listener_token);
			return -EBUSY;
		}
		dtfs_srv.listener = sock;
	}
	p = dts_slot.pending_conn_bytes;
	for (i = 0; i < dts_slot.pending_conn_count; i++) {
		const struct dtfs_slot_conn_env *ce =
			&dts_slot.pending_conn_envs[i];
		u32 phase = dts_slot_cursor_le32(ce->rx_cursor);
		u32 head_have = dts_slot_cursor_le32(ce->rx_cursor + 4);
		u32 payload_len = dts_slot_cursor_le32(ce->rx_cursor + 8);
		u32 payload_have = dts_slot_cursor_le32(ce->rx_cursor + 12);
		u32 caps_granted = dts_slot_cursor_le32(ce->rx_cursor + 16);
		bool mid_frame = phase != DTFS_ABI_RX_PHASE_IDLE;
		struct dts_conn *conn;

		sock = dts_slot.core->handle_take(ce->sock_token,
						  DTFS_ABI_HANDLE_SOCKET, &len);
		if (!sock) {
			ret = -EINVAL;
			break;
		}
		conn = dts_conn_adopt(sock, ce->mount_id, ce->uid,
				      !!(ce->flags & DTFS_ABI_CONN_F_AUTHED),
				      caps_granted, mid_frame, head_have,
				      payload_len, payload_have, p,
				      p + head_have);
		if (IS_ERR(conn)) {
			dts_slot.core->handle_put(ce->sock_token);
			ret = PTR_ERR(conn);
			break;
		}
		p += (size_t)head_have + (size_t)payload_have;
	}
	if (ret) {
		/* Discard everything adopted so far; the sockets stay with
		 * the old slot, which aborts back into service. */
		dts_server_detach_all();
		dtfs_srv.listener = NULL;
		dts_slot_drop_pending();
		return ret;
	}
	dts_slot_drop_pending();
	dts_slot.adopted = true;
	pr_info("dtfs_srv(%s): adopted %u connections\n", KBUILD_MODNAME,
		env->conn_count);
	return 0;
}

/* ----------------------------------------- activate / commit / abort */

static int dts_slot_activate(u64 epoch)
{
	int ret;

	ret = dts_slot_inject_stall(DTS_INJ_READY, 0);
	if (ret)
		return ret;
	/* Established before the device appears: a successor that imported
	 * exporter state keeps its inherited lineage id (set_epoch does not
	 * override an imported id); one that did not (old-source handover)
	 * takes this activation epoch. */
	dts_export_set_epoch(epoch);
	dts_slot.epoch = epoch;
	dts_slot_attach_counters(epoch);
	dts_slot.state = DTFS_SLOT_STATE_READY;
	/* Publish the export device here (READY, gate still closed): the
	 * exporter already carries the imported state, so a reader that
	 * reconnects after the slot switch resumes on the same stream. */
	ret = dts_control_dev_register();
	if (ret)
		goto out_unwind;
	ret = dts_server_activate_adopted();
	if (ret) {
		dts_control_dev_unregister();
		goto out_unwind;
	}
	return 0;
out_unwind:
	/* The arbiter abort path discards the epoch record; do not keep
	 * accumulating on it. */
	dts_slot.epoch_blk = NULL;
	dts_slot.ring = NULL;
	return ret;
}

static int dts_slot_commit(u64 epoch)
{
	int ret;

	ret = dts_slot_inject_stall(DTS_INJ_COMMIT, 0);
	if (ret)
		return ret;
	/* The export device must already be published (activate()); fail the
	 * commit before the gate opens rather than hide a missing node. */
	ret = dts_control_dev_register();
	if (ret)
		return ret;
	if (!dts_slot.epoch_blk ||
	    READ_ONCE(dts_slot.epoch_blk->epoch) != epoch)
		dts_slot_attach_counters(epoch);
	dts_slot.epoch = epoch;
	dts_slot.state = DTFS_SLOT_STATE_ACTIVE;
	dts_server_open_gate();
	pr_info("dtfs_srv(%s): committed epoch %llu, gate open\n",
		KBUILD_MODNAME, (unsigned long long)epoch);
	return 0;
}

/* A13 H4 abort semantics: a candidate that never imported state never
 * touched live FS state, so the abort leaves it registered, cold and
 * reusable for another attempt.  Once import_state() rebuilt the FS state
 * the slot cannot cheaply unbuild it; it dismantles everything it built
 * (adopted sockets are detached, never closed) and reports the candidate as
 * unusable so the arbiter marks it POISONED.  The return value is the
 * poisoning signal, not a failure of the cleanup. */
static int dts_slot_abort_import(u32 reason)
{
	bool dirty = dts_slot.imported || dts_slot.adopted ||
		     dts_slot.pending_blob;

	pr_info("dtfs_srv(%s): abort_import reason=%u (imported=%d adopted=%d)\n",
		KBUILD_MODNAME, reason, dts_slot.imported ? 1 : 0,
		dts_slot.adopted ? 1 : 0);
	if (dts_slot.adopted) {
		dts_server_detach_all();
		dtfs_srv.listener = NULL;
		dts_slot.adopted = false;
	}
	dts_slot_drop_pending();
	dts_control_dev_unregister();
	dts_slot.epoch_blk = NULL;
	dts_slot.ring = NULL;
	dts_slot.state = DTFS_SLOT_STATE_COLD;
	if (dts_slot.imported) {
		dts_slot_state_teardown();
		dts_slot.imported = false;
		return -EIO;	/* arbiter: POISONED, reload required */
	}
	return dirty ? -EIO : 0;
}

static int dts_slot_resume(void)
{
	int ret;

	dts_slot_drop_pending();
	dts_server_resume();
	WRITE_ONCE(dts_slot.handover, false);
	/* The aborted handover gives the export device back to this slot. */
	ret = dts_control_dev_register();
	dts_slot.state = DTFS_SLOT_STATE_ACTIVE;
	return ret;
}

static int dts_slot_retire(u32 reason)
{
	pr_info("dtfs_srv(%s): retire reason=%u\n", KBUILD_MODNAME, reason);
	dts_slot_drop_pending();
	dts_control_dev_unregister();
	if (reason == DTFS_ARB_RETIRE_SHUTDOWN) {
		/* Shutdown tears down the whole slot: close the listener and
		 * every client socket owned by this slot so none leak. */
		dts_server_stop();
	} else {
		/* Handover retire is detach-only: the successor owns every
		 * socket that was handed over; release() frees local
		 * structures without closing them. */
		dts_server_detach_all();
	}
	WRITE_ONCE(dts_slot.handover, false);
	dts_slot_state_teardown();
	dts_slot.epoch_blk = NULL;
	dts_slot.ring = NULL;
	dts_slot.imported = false;
	dts_slot.adopted = false;
	dts_slot.state = DTFS_SLOT_STATE_RETIRED;
	return 0;
}

static int dts_slot_status(struct dtfs_slot_status *out)
{
	if (!out)
		return -EINVAL;
	memset(out, 0, sizeof(*out));
	dts_slot_build_id(out->build_id, sizeof(out->build_id));
	out->abi_major = DTFS_SRV_ABI_MAJOR;
	out->abi_minor = DTFS_SRV_ABI_MINOR;
	out->vermagic_hash = 0;
	out->epoch = dts_slot.epoch;
	out->mount_pins = (u32)atomic64_read(&dtfs_srv.stats.mounts_live);
	out->conn_pins = (u32)atomic64_read(&dtfs_srv.stats.conns_live);
	out->state = dts_slot.state;
	return 0;
}

static struct dtfs_slot_ops_v1 dts_slot_ops_v1 = {
	.abi_major = DTFS_SRV_ABI_MAJOR,
	.abi_minor = DTFS_SRV_ABI_MINOR,
	.probe = dts_slot_probe,
	.start = dts_slot_start,
	.park = dts_slot_park,
	.drain_done = dts_slot_drain_done,
	.export_state = dts_slot_export_state,
	.import_state = dts_slot_import_state,
	.adopt_env = dts_slot_adopt_env,
	.activate = dts_slot_activate,
	.commit = dts_slot_commit,
	.abort_import = dts_slot_abort_import,
	.resume = dts_slot_resume,
	.retire = dts_slot_retire,
	.status = dts_slot_status,
};

/* ------------------------------------------------- arbiter attachment */

/* Is a compatible arbiter loaded?  The symbol reference keeps the arbiter
 * module alive for the duration of the registration. */
bool dts_slot_arbiter_present(void)
{
	struct dtfs_arbiter_ops_v1 *core;
	bool ok;

	core = symbol_get(dtfs_core_ops_v1);
	if (!core)
		return false;
	ok = core->abi_major == DTFS_SRV_ABI_MAJOR &&
	     core->abi_minor >= 1 && core->slot_register &&
	     core->slot_unregister;
	symbol_put(dtfs_core_ops_v1);
	return ok;
}

int dts_slot_attach_arbiter(void)
{
	struct dtfs_arbiter_ops_v1 *core;
	int ret;

	core = symbol_get(dtfs_core_ops_v1);
	if (!core)
		return -ENODEV;
	if (core->abi_major != DTFS_SRV_ABI_MAJOR || core->abi_minor < 1 ||
	    !core->slot_register) {
		symbol_put(dtfs_core_ops_v1);
		return -EPROTONOSUPPORT;
	}
	dts_slot.core = core;
	dts_slot.managed = true;
	dts_slot_ops_v1.core = core;
	dts_slot_build_id(dts_slot_ops_v1.build_id,
			  sizeof(dts_slot_ops_v1.build_id));
	ret = core->slot_register(dts_slot_modname(), THIS_MODULE,
				  &dts_slot_ops_v1, 0, &dts_slot.slot_id);
	if (ret) {
		pr_err("dtfs_srv: arbiter registration failed: %d\n", ret);
		dts_slot.core = NULL;
		dts_slot.managed = false;
		dts_slot_ops_v1.core = NULL;
		symbol_put(dtfs_core_ops_v1);
		return ret;
	}
	dts_slot.registered = true;
	pr_info("dtfs_srv: registered with arbiter as slot %llu\n",
		(unsigned long long)dts_slot.slot_id);
	return 0;
}

void dts_slot_detach_arbiter(void)
{
	if (!dts_slot.core)
		return;
	if (dts_slot.registered) {
		dts_slot.core->slot_unregister(dts_slot.slot_id);
		dts_slot.registered = false;
	}
	symbol_put(dtfs_core_ops_v1);
	dts_slot.core = NULL;
	dts_slot_ops_v1.core = NULL;
	dts_slot.managed = false;
}
