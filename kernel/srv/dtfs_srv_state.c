// SPDX-License-Identifier: GPL-2.0-only
/*
 * DTFS server state export/import v1 (A13 H2).  Design:
 * doc/design/srv-hot-upgrade.md §4.4 and Appendix A; the frozen envelope and
 * record headers live in dtfs_srv_abi.h, the record payloads in
 * dtfs_srv_state.h.
 *
 * Export emits records in the appendix order (identity, mounts, namespace
 * objects, handles, chunks, trees, snapshots, cursors, stats, END) and
 * captures the whole namespace under one ns_lock read hold so the record
 * set is internally consistent.  The stream is built in memory (envelope
 * reserved first, patched last) and handed to the sink once.
 *
 * Import is strictly validate-then-build: two parse passes collect the
 * record sets and check every design §4.4 invariant (framing, version, CRC,
 * reference closure, refcount equations, the budget equation, cursor
 * monotonicity, claim consistency) before the first object is created.
 * Only allocation/budget errors can fail the build, and they roll the
 * whole import back to the empty slot.
 */
#include <linux/crc32.h>
#include <linux/kernel.h>
#include <linux/log2.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/xattr.h>
#include <linux/utsname.h>
#include <linux/vmalloc.h>
#include <asm/unaligned.h>

#include "dtfs_srv.h"
#include "dtfs_srv_chunk.h"
#include "dtfs_srv_export.h"
#include "dtfs_srv_state.h"
#include "dtfs_srv_tree.h"

#define DTS_STATE_SNAP_NAME_MAX 256U

static u64 dts_state_hash64(const void *data, u32 len)
{
	u64 h = 0xcbf29ce484222325ULL;
	const u8 *p = data;
	u32 i;

	for (i = 0; i < len; i++)
		h = (h ^ p[i]) * 0x100000001b3ULL;
	return h;
}

/* ================= export ================= */

struct dts_state_out {
	u8 *buf;
	u32 len;
	u32 cap;
	u32 rec_count;
	u64 payload_bytes;
};

struct dts_state_export {
	struct dts_state_out out;
	u64 source_epoch;
	u64 build_id_hash;
	u64 vermagic_hash;
	u64 srcversion_hash;
	char build_id[DTFS_SRV_ABI_BUILD_ID_BYTES];
	struct xarray cid_set;		/* reachable exporting cids */
	struct xarray node_set;		/* emitted tree node ids */
	u64 budget_recomputed;
	u64 max_ino;
	u64 max_fh;
	u64 max_cookie;
	u64 inode_count;
	u64 handle_count;
	u64 chunk_count;
	u64 chunk_bytes;
};

static int dts_state_out_grow(struct dts_state_out *out, u32 need)
{
	u32 cap = out->cap ? out->cap : 64U * 1024U;
	u8 *buf;

	while (cap < out->len + need) {
		if (cap > (64U * 1024U * 1024U))
			return -EFBIG;
		cap <<= 1;
	}
	buf = kvzalloc(cap, GFP_KERNEL | __GFP_NOWARN);
	if (!buf)
		buf = vmalloc(cap);
	if (!buf)
		return -ENOMEM;
	memcpy(buf, out->buf, out->len);
	kvfree(out->buf);
	out->buf = buf;
	out->cap = cap;
	return 0;
}

static int dts_state_rec(struct dts_state_out *out, u16 type, u16 flags,
			 const void *payload, u32 len)
{
	struct dtfs_state_rec_hdr hdr;

	if (len > DTS_STATE_REC_MAX)
		return -E2BIG;
	if (out->len + sizeof(hdr) + len > out->cap) {
		int ret = dts_state_out_grow(out, sizeof(hdr) + len);

		if (ret)
			return ret;
	}
	hdr.type = type;
	hdr.flags = flags;
	hdr.len = len;
	memcpy(out->buf + out->len, &hdr, sizeof(hdr));
	out->len += sizeof(hdr);
	if (len) {
		memcpy(out->buf + out->len, payload, len);
		out->len += len;
	}
	out->rec_count++;
	out->payload_bytes += len;
	return 0;
}

static void dts_state_export_ident(struct dts_state_export *ex)
{
	struct module *mod = THIS_MODULE;
	const char *srcversion = mod ? mod->srcversion : "";

	{
		char tmp[128];

		snprintf(tmp, sizeof(tmp), "%s:%s:%s", KBUILD_MODNAME,
			 utsname()->release, srcversion);
		strscpy(ex->build_id, tmp, sizeof(ex->build_id));
	}
	ex->build_id_hash = dts_state_hash64(ex->build_id,
					     strlen(ex->build_id));
	ex->vermagic_hash = dts_state_hash64(utsname()->release,
					     strlen(utsname()->release));
	ex->srcversion_hash = dts_state_hash64(srcversion, strlen(srcversion));
}

static int dts_state_export_ident_recs(struct dts_state_export *ex)
{
	struct dts_state_slot_info info;
	struct dts_state_config cfg;
	int ret;

	memset(&info, 0, sizeof(info));
	info.abi_major = DTFS_SRV_ABI_MAJOR;
	info.abi_minor = DTFS_SRV_ABI_MINOR;
	info.tree_gran = dts_tree_gran();
	info.tree_height = dts_tree_height();
	info.build_id_hash = ex->build_id_hash;
	info.vermagic_hash = ex->vermagic_hash;
	info.srcversion_hash = ex->srcversion_hash;
	memcpy(info.build_id, ex->build_id, sizeof(info.build_id));
	ret = dts_state_rec(&ex->out, DTFS_SRV_REC_SLOT_INFO, 0, &info,
			    sizeof(info));
	if (ret)
		return ret;
	memset(&cfg, 0, sizeof(cfg));
	cfg.tree_gran = dts_tree_gran();
	cfg.max_bytes = dtfs_srv.cap_bytes;
	cfg.cap_bytes = dtfs_srv.cap_bytes;
	cfg.max_conns = dtfs_srv.conn_limit;
	cfg.zombie_grace_ms = 120000;
	return dts_state_rec(&ex->out, DTFS_SRV_REC_CONFIG, 0, &cfg,
			     sizeof(cfg));
}

static int dts_state_export_mounts(struct dts_state_export *ex)
{
	struct dts_mount *mount;
	struct dts_tombstone *tomb;
	int ret = 0;

	mutex_lock(&dtfs_srv.mount_lock);
	list_for_each_entry(mount, &dtfs_srv.mounts, node) {
		struct dts_state_mount m;

		memset(&m, 0, sizeof(m));
		m.mount_id = mount->mount_id;
		m.uid = mount->uid;
		m.claim_root = mount->claim_root;
		m.claim_epoch = mount->claim_epoch;
		m.claim_flags = mount->claim_flags;
		m.granted_flags = mount->granted_flags;
		m.owner_pid = mount->owner_pid;
		m.owner_pidns = mount->owner_pidns;
		m.idle_ms = dts_state_mount_idle_ms(mount);
		ret = dts_state_rec(&ex->out, DTFS_SRV_REC_MOUNT, 0, &m,
				    sizeof(m));
		if (ret)
			break;
	}
	list_for_each_entry(tomb, &dtfs_srv.tombstones, node) {
		struct dts_state_tombstone t;

		if (ret || time_after(jiffies, tomb->expires))
			continue;
		t.mount_id = tomb->mount_id;
		t.ttl_ms = jiffies_to_msecs(tomb->expires - jiffies);
		t.reserved = 0;
		ret = dts_state_rec(&ex->out, DTFS_SRV_REC_TOMBSTONE, 0, &t,
				    sizeof(t));
	}
	mutex_unlock(&dtfs_srv.mount_lock);
	return ret;
}

static int dts_state_export_inodes(struct dts_state_export *ex)
{
	struct dts_inode *inode;
	unsigned long index;
	int ret = 0;

	xa_for_each(&dtfs_srv.inodes, index, inode) {
		struct dts_state_inode rec;

		memset(&rec, 0, sizeof(rec));
		mutex_lock(&inode->lock);
		/* A10-C1 barrier: the stream carries the tree and the chunks, so
		 * buffered partial-granule writes must be COW'd into the tree
		 * before either phase walks them (this inode phase runs before
		 * the chunk and tree phases; the slot is parked, so nothing
		 * re-buffers behind us). */
		if (inode->kind == DTS_KIND_REG) {
			int wret = dts_tree_flush_wbufs(inode);

			if (wret) {
				mutex_unlock(&inode->lock);
				return wret;
			}
		}
		rec.ino = inode->ino;
		rec.parent = inode->parent;
		rec.size = inode->size;
		rec.trunc_watermark = inode->trunc_watermark;
		rec.atime_ns = inode->atime_ns;
		rec.mtime_ns = inode->mtime_ns;
		rec.ctime_ns = inode->ctime_ns;
		rec.generation = inode->generation;
		rec.kind = inode->kind;
		rec.mode = inode->mode;
		rec.uid = inode->uid;
		rec.gid = inode->gid;
		rec.nlink = inode->nlink;
		rec.rdev = inode->rdev;
		rec.zombie_ttl_ms = (inode->zombie_expires &&
				     time_after(inode->zombie_expires, jiffies)) ?
			jiffies_to_msecs(inode->zombie_expires - jiffies) : 0;
		rec.flags = inode->snap_owned ? 1U : 0U;
		mutex_unlock(&inode->lock);
		ret = dts_state_rec(&ex->out, DTFS_SRV_REC_INODE, 0, &rec,
				    sizeof(rec));
		if (ret)
			break;
		ex->inode_count++;
		ex->budget_recomputed += sizeof(struct dts_inode);
		if (rec.ino > ex->max_ino)
			ex->max_ino = rec.ino;
	}
	return ret;
}

static int dts_state_export_dirents(struct dts_state_export *ex)
{
	struct dts_inode *inode;
	unsigned long index;
	int ret = 0;

	xa_for_each(&dtfs_srv.inodes, index, inode) {
		struct dts_dirent *de;

		if (inode->kind != DTS_KIND_DIR)
			continue;
		/* Cookie order: the importer re-establishes the same
		 * creation-order list and pagination behaviour. */
		list_for_each_entry(de, &inode->u.dir.ck_entries, ck_node) {
			u8 buf[sizeof(struct dts_state_dirent) + DTS_NAME_MAX];
			struct dts_state_dirent *d =
				(struct dts_state_dirent *)buf;

			memset(d, 0, sizeof(*d));
			d->dir_ino = inode->ino;
			d->child_ino = de->ino;
			d->cookie = de->cookie;
			d->name_len = de->len;
			memcpy(buf + sizeof(*d), de->name, de->len);
			ret = dts_state_rec(&ex->out, DTFS_SRV_REC_DIRENT, 0,
					    buf, sizeof(*d) + de->len);
			if (ret)
				return ret;
			ex->budget_recomputed += sizeof(struct dts_dirent) +
						 de->len + 1;
			if (de->cookie > ex->max_cookie)
				ex->max_cookie = de->cookie;
		}
	}
	return 0;
}

static int dts_state_export_xattrs(struct dts_state_export *ex)
{
	struct dts_inode *inode;
	unsigned long index;
	int ret = 0;

	xa_for_each(&dtfs_srv.inodes, index, inode) {
		struct dts_xattr *xa;

		mutex_lock(&inode->lock);
		list_for_each_entry(xa, &inode->xattrs, node) {
			u8 *buf;
			struct dts_state_xattr *x;
			u32 total;

			if (xa->nlen > U16_MAX || xa->vlen > U16_MAX) {
				mutex_unlock(&inode->lock);
				return -E2BIG;
			}
			total = sizeof(*x) + xa->nlen + xa->vlen;

			buf = kvzalloc(total, GFP_KERNEL);
			if (!buf) {
				mutex_unlock(&inode->lock);
				return -ENOMEM;
			}
			x = (struct dts_state_xattr *)buf;
			x->ino = inode->ino;
			x->nlen = (u16)xa->nlen;
			x->vlen = (u16)xa->vlen;
			memcpy(buf + sizeof(*x), xa->data, xa->nlen);
			memcpy(buf + sizeof(*x) + xa->nlen,
			       xa->data + xa->nlen, xa->vlen);
			ret = dts_state_rec(&ex->out, DTFS_SRV_REC_XATTR, 0,
					    buf, total);
			kvfree(buf);
			if (ret) {
				mutex_unlock(&inode->lock);
				return ret;
			}
			/* xattr charges are rounded up to a power of two */
			ex->budget_recomputed += roundup_pow_of_two(
				(u64)xa->nlen + xa->vlen +
				sizeof(struct dts_xattr));
		}
		mutex_unlock(&inode->lock);
	}
	return 0;
}

static int dts_state_export_symlinks_zombies(struct dts_state_export *ex)
{
	struct dts_inode *inode;
	unsigned long index;
	int ret = 0;

	xa_for_each(&dtfs_srv.inodes, index, inode) {
		if (inode->kind == DTS_KIND_SYMLINK) {
			u8 *buf;
			struct dts_state_symlink *s;
			u32 len, total;

			mutex_lock(&inode->lock);
			len = inode->u.symlink.len;
			total = sizeof(*s) + len;
			buf = kvzalloc(total ? total : 1, GFP_KERNEL);
			if (!buf) {
				mutex_unlock(&inode->lock);
				return -ENOMEM;
			}
			s = (struct dts_state_symlink *)buf;
			s->ino = inode->ino;
			s->len = len;
			if (len)
				memcpy(buf + sizeof(*s),
				       inode->u.symlink.target, len);
			mutex_unlock(&inode->lock);
			ret = dts_state_rec(&ex->out, DTFS_SRV_REC_SYMLINK,
					    0, buf, total);
			kvfree(buf);
			if (ret)
				return ret;
			ex->budget_recomputed += len + 1;
		}
	}
	xa_for_each(&dtfs_srv.inodes, index, inode) {
		struct dts_state_zombie z;

		if (!inode->zombie_expires)
			continue;
		z.ino = inode->ino;
		z.ttl_ms = time_after(inode->zombie_expires, jiffies) ?
			jiffies_to_msecs(inode->zombie_expires - jiffies) : 0;
		z.reserved = 0;
		ret = dts_state_rec(&ex->out, DTFS_SRV_REC_ZOMBIE, 0, &z,
				    sizeof(z));
		if (ret)
			return ret;
	}
	return 0;
}

static int dts_state_export_handles(struct dts_state_export *ex)
{
	struct dts_handle *handle;
	unsigned long index = 0;
	int ret = 0;

	mutex_lock(&dtfs_srv.handle_lock);
	xa_for_each(&dtfs_srv.handles, index, handle) {
		struct dts_state_handle h;

		memset(&h, 0, sizeof(h));
		h.fh = handle->fh;
		h.ino = handle->ino;
		h.mount_id = handle->mount_id;
		h.uid = handle->uid;
		h.open_flags = handle->open_flags;
		h.pin = handle->pin ? 1 : 0;
		ret = dts_state_rec(&ex->out, DTFS_SRV_REC_HANDLE, 0, &h,
				    sizeof(h));
		if (ret)
			break;
		ex->handle_count++;
		ex->budget_recomputed += sizeof(struct dts_handle);
		if (h.fh > ex->max_fh)
			ex->max_fh = h.fh;
	}
	mutex_unlock(&dtfs_srv.handle_lock);
	return ret;
}

static int dts_state_collect_cb(void *ctx, __u64 node_id, u8 level, u32 refs,
				bool leaf, const __u64 *slots)
{
	struct dts_state_export *ex = ctx;
	u32 i;

	(void)node_id;
	(void)level;
	(void)refs;
	if (!leaf)
		return 0;
	for (i = 0; i < DTS_TREE_FANOUT; i++) {
		if (!slots[i])
			continue;
		if (xa_load(&ex->cid_set, slots[i]))
			continue;
		if (xa_err(xa_store(&ex->cid_set, slots[i],
				    xa_mk_value(1), GFP_KERNEL)))
			return -ENOMEM;
	}
	return 0;
}

static int dts_state_export_chunks(struct dts_state_export *ex)
{
	struct dts_inode *inode;
	unsigned long index;
	unsigned long cid_idx;
	void *v;
	int ret = 0;

	xa_for_each(&dtfs_srv.inodes, index, inode) {
		if (inode->kind != DTS_KIND_REG || !inode->tree)
			continue;
		mutex_lock(&inode->lock);
		ret = dts_tree_state_walk(inode, dts_state_collect_cb, ex, NULL);
		mutex_unlock(&inode->lock);
		if (ret)
			return ret;
	}
	xa_for_each(&ex->cid_set, cid_idx, v) {
		u64 cid = cid_idx;
		struct dts_state_chunk c;
		struct dts_state_chunk_mem *cm;
		u8 id[32];
		u32 id_len = 0, state = 0, refs = 0;
		u64 disk_off = 0, meta = 0, mem = 0, len;
		u8 *payload;
		u32 got = 0, total;

		if (dts_chunk_state_get(cid, &state, &refs, &disk_off, &meta,
					&mem))
			return -ENOENT;
		if (state == 2 /* ON_DISK */)
			return -EOPNOTSUPP;	/* local tier active */
		if (dts_chunk_ident_get(cid, id, &id_len) || id_len != 32)
			return -EIO;
		len = dts_chunk_size(cid);
		if (!len || len > DTFS_MAX_PAYLOAD)
			return -EIO;
		memset(&c, 0, sizeof(c));
		c.cid = cid;
		memcpy(c.digest, id, 32);
		c.id_len = id_len;
		c.len = (u32)len;
		c.refs = refs;
		c.state = state;
		c.meta_charge = meta;
		c.mem_charge = mem;
		ret = dts_state_rec(&ex->out, DTFS_SRV_REC_CHUNK, 0, &c,
				    sizeof(c));
		if (ret)
			return ret;
		total = sizeof(*cm) + (u32)len;
		payload = kvzalloc(total, GFP_KERNEL);
		if (!payload)
			return -ENOMEM;
		cm = (struct dts_state_chunk_mem *)payload;
		cm->cid = cid;
		cm->len = (u32)len;
		cm->reserved = 0;
		ret = dts_chunk_read(cid, 0, (u32)len,
				     payload + sizeof(*cm), &got);
		if (ret || got != len) {
			kvfree(payload);
			return ret ? ret : -EIO;
		}
		ret = dts_state_rec(&ex->out, DTFS_SRV_REC_CHUNK_MEM, 0,
				    payload, total);
		kvfree(payload);
		if (ret)
			return ret;
		ex->chunk_count++;
		ex->chunk_bytes += len;
		ex->budget_recomputed += meta + mem;
	}
	return 0;
}

static int dts_state_tree_emit_cb(void *ctx, __u64 node_id, u8 level,
				  u32 refs, bool leaf, const __u64 *slots)
{
	struct dts_state_export *ex = ctx;
	struct dts_state_tree_node rec;
	u32 i;

	if (xa_load(&ex->node_set, node_id))
		return 0;	/* shared node, first post-order visit wins */
	if (xa_err(xa_store(&ex->node_set, node_id, xa_mk_value(1), GFP_KERNEL)))
		return -ENOMEM;
	memset(&rec, 0, sizeof(rec));
	rec.node_id = node_id;
	rec.refs = refs;
	rec.level = level;
	rec.leaf = leaf ? 1 : 0;
	for (i = 0; i < DTS_TREE_FANOUT; i++)
		rec.slot[i] = slots[i];
	return dts_state_rec(&ex->out, DTFS_SRV_REC_TREE_NODE, 0, &rec,
			     sizeof(rec));
}

static int dts_state_export_trees(struct dts_state_export *ex)
{
	struct dts_inode *inode;
	unsigned long index;
	int ret = 0;

	xa_for_each(&dtfs_srv.inodes, index, inode) {
		struct dts_state_tree_root root;
		u64 root_id = 0;

		if (inode->kind != DTS_KIND_REG || !inode->tree)
			continue;
		mutex_lock(&inode->lock);
		ret = dts_tree_state_walk(inode, dts_state_tree_emit_cb, ex,
					  &root_id);
		mutex_unlock(&inode->lock);
		if (ret)
			return ret;
		if (!root_id)
			continue;
		memset(&root, 0, sizeof(root));
		root.ino = inode->ino;
		root.node_id = root_id;
		root.height = dts_tree_height();
		ret = dts_state_rec(&ex->out, DTFS_SRV_REC_TREE_ROOT, 0,
				    &root, sizeof(root));
		if (ret)
			return ret;
	}
	return 0;
}

static int dts_state_export_snapshots(struct dts_state_export *ex)
{
	struct dts_snap_export *snaps;
	u64 cursor = 0;
	u32 cap = dts_snap_state_count();
	u32 n = 0, i;
	int ret = 0;

	if (!cap)
		return 0;
	snaps = kvcalloc(cap, sizeof(*snaps), GFP_KERNEL);
	if (!snaps)
		return -ENOMEM;
	while (n < cap && dts_snap_export_next(&cursor, &snaps[n]) == 0)
		n++;
	for (i = 0; i < n; i++) {
		u8 buf[sizeof(struct dts_state_snapshot) +
		       DTS_STATE_SNAP_NAME_MAX];
		struct dts_state_snapshot *s = (struct dts_state_snapshot *)buf;

		memset(s, 0, sizeof(*s));
		s->seq = snaps[i].seq;
		s->root_ino = snaps[i].root_ino;
		s->created_ns = snaps[i].created_ns;
		s->inodes = snaps[i].inodes;
		s->uid = snaps[i].uid;
		s->name_len = snaps[i].name_len;
		memcpy(buf + sizeof(*s), snaps[i].name, snaps[i].name_len);
		ret = dts_state_rec(&ex->out, DTFS_SRV_REC_SNAPSHOT, 0, buf,
				    sizeof(*s) + snaps[i].name_len);
		if (ret)
			break;
	}
	kvfree(snaps);
	return ret;
}

static int dts_state_export_cursors_stats(struct dts_state_export *ex)
{
	struct dts_state_cursors cur;
	struct dts_state_disk_tier tier = { .enabled = 0 };
	struct dts_state_stat st;
	int ret;

	ret = dts_state_rec(&ex->out, DTFS_SRV_REC_DISK_TIER, 0, &tier,
			    sizeof(tier));
	if (ret)
		return ret;
	memset(&cur, 0, sizeof(cur));
	cur.next_ino = dtfs_srv.next_ino;
	cur.lease_cursor = (u64)atomic64_read(&dtfs_srv.lease_cursor);
	cur.next_fh = dtfs_srv.next_fh;
	cur.dirent_seq = (u64)atomic64_read(&dtfs_srv.dirent_seq);
	ret = dts_state_rec(&ex->out, DTFS_SRV_REC_CURSORS, 0, &cur,
			    sizeof(cur));
	if (ret)
		return ret;
#define DTS_STAT_EMIT(id_, val_) do {					\
	memset(&st, 0, sizeof(st));					\
	st.id = (id_);							\
	st.value = (u64)(val_);						\
	ret = dts_state_rec(&ex->out, DTFS_SRV_REC_STATS, 0, &st,	\
			    sizeof(st));				\
	if (ret)							\
		return ret;						\
} while (0)
	DTS_STAT_EMIT(DTS_STATE_STAT_AUTH, atomic64_read(&dtfs_srv.stats.auth));
	DTS_STAT_EMIT(DTS_STATE_STAT_AUTH_FAIL,
		      atomic64_read(&dtfs_srv.stats.auth_fail));
	DTS_STAT_EMIT(DTS_STATE_STAT_LOOKUP,
		      atomic64_read(&dtfs_srv.stats.lookup));
	DTS_STAT_EMIT(DTS_STATE_STAT_GETATTR,
		      atomic64_read(&dtfs_srv.stats.getattr));
	DTS_STAT_EMIT(DTS_STATE_STAT_READDIR,
		      atomic64_read(&dtfs_srv.stats.readdir));
	DTS_STAT_EMIT(DTS_STATE_STAT_CREATE,
		      atomic64_read(&dtfs_srv.stats.create));
	DTS_STAT_EMIT(DTS_STATE_STAT_OPEN, atomic64_read(&dtfs_srv.stats.open));
	DTS_STAT_EMIT(DTS_STATE_STAT_CLOSE,
		      atomic64_read(&dtfs_srv.stats.close));
	DTS_STAT_EMIT(DTS_STATE_STAT_READ_OPS,
		      atomic64_read(&dtfs_srv.stats.read_ops));
	DTS_STAT_EMIT(DTS_STATE_STAT_READ_BYTES,
		      atomic64_read(&dtfs_srv.stats.read_bytes));
	DTS_STAT_EMIT(DTS_STATE_STAT_WRITE_OPS,
		      atomic64_read(&dtfs_srv.stats.write_ops));
	DTS_STAT_EMIT(DTS_STATE_STAT_WRITE_BYTES,
		      atomic64_read(&dtfs_srv.stats.write_bytes));
	DTS_STAT_EMIT(DTS_STATE_STAT_SETATTR,
		      atomic64_read(&dtfs_srv.stats.setattr));
	DTS_STAT_EMIT(DTS_STATE_STAT_UNLINK,
		      atomic64_read(&dtfs_srv.stats.unlink));
	DTS_STAT_EMIT(DTS_STATE_STAT_RENAME,
		      atomic64_read(&dtfs_srv.stats.rename));
	DTS_STAT_EMIT(DTS_STATE_STAT_LINK, atomic64_read(&dtfs_srv.stats.link));
	DTS_STAT_EMIT(DTS_STATE_STAT_SYMLINK,
		      atomic64_read(&dtfs_srv.stats.symlink));
	DTS_STAT_EMIT(DTS_STATE_STAT_CLAIM,
		      atomic64_read(&dtfs_srv.stats.claim));
	DTS_STAT_EMIT(DTS_STATE_STAT_HEARTBEAT,
		      atomic64_read(&dtfs_srv.stats.heartbeat));
	DTS_STAT_EMIT(DTS_STATE_STAT_ENDMOUNT,
		      atomic64_read(&dtfs_srv.stats.endmount));
	DTS_STAT_EMIT(DTS_STATE_STAT_JOURNAL_BATCHES,
		      atomic64_read(&dtfs_srv.stats.journal_batches));
	DTS_STAT_EMIT(DTS_STATE_STAT_JOURNAL_ITEMS,
		      atomic64_read(&dtfs_srv.stats.journal_items));
	DTS_STAT_EMIT(DTS_STATE_STAT_INO_LEASES,
		      atomic64_read(&dtfs_srv.stats.ino_leases));
	DTS_STAT_EMIT(DTS_STATE_STAT_SNAPSHOT_CREATES,
		      atomic64_read(&dtfs_srv.stats.snapshot_creates));
	DTS_STAT_EMIT(DTS_STATE_STAT_SNAPSHOT_CLONES,
		      atomic64_read(&dtfs_srv.stats.snapshot_clones));
	DTS_STAT_EMIT(DTS_STATE_STAT_SNAPSHOT_DELETES,
		      atomic64_read(&dtfs_srv.stats.snapshot_deletes));
	DTS_STAT_EMIT(DTS_STATE_STAT_USED_BYTES,
		      atomic64_read(&dtfs_srv.used_bytes));
	DTS_STAT_EMIT(DTS_STATE_STAT_INODES_LIVE, ex->inode_count);
	DTS_STAT_EMIT(DTS_STATE_STAT_HANDLES_LIVE, ex->handle_count);
	DTS_STAT_EMIT(DTS_STATE_STAT_CHUNK_COUNT, ex->chunk_count);
	DTS_STAT_EMIT(DTS_STATE_STAT_CHUNK_BYTES, ex->chunk_bytes);
#undef DTS_STAT_EMIT
	return 0;
}

/* A13 minor 3: the exporter's continuation state rides between STATS and
 * END as an OPTIONAL record.  A slot whose export capability is not up
 * (non-SHA-256 identity) emits nothing: there is no lineage to carry. */
static int dts_state_export_exporter(struct dts_state_out *out)
{
	void *buf = NULL;
	u32 len = 0;
	int ret;

	if (!dts_export_capable())
		return 0;
	ret = dts_export_state_snapshot(&buf, &len);
	if (!ret)
		ret = dts_export_state_selfcheck(buf, len);
	if (!ret)
		ret = dts_state_rec(out, DTFS_SRV_REC_EXPORT_STATE,
				    DTFS_SRV_REC_F_OPTIONAL, buf, len);
	kvfree(buf);
	return ret;
}

static int dts_state_export_build(struct dts_state_export *ex,
				  const struct dts_state_extra *extra)
{
	struct dts_state_out *out = &ex->out;
	struct dtfs_state_hdr *hdr;
	struct dts_state_end end;
	int ret;

	dts_state_export_ident(ex);
	ret = dts_state_out_grow(out, DTFS_SRV_STATE_HDR_BYTES);
	if (ret)
		return ret;
	memset(out->buf, 0, DTFS_SRV_STATE_HDR_BYTES);
	out->len = DTFS_SRV_STATE_HDR_BYTES;
	ret = dts_state_export_ident_recs(ex);
	if (!ret)
		ret = dts_state_export_mounts(ex);
	if (!ret) {
		down_read(&dtfs_srv.ns_lock);
		ret = dts_state_export_inodes(ex);
		if (!ret)
			ret = dts_state_export_dirents(ex);
		if (!ret)
			ret = dts_state_export_xattrs(ex);
		if (!ret)
			ret = dts_state_export_symlinks_zombies(ex);
		if (!ret)
			ret = dts_state_export_handles(ex);
		if (!ret)
			ret = dts_state_export_chunks(ex);
		if (!ret)
			ret = dts_state_export_trees(ex);
		up_read(&dtfs_srv.ns_lock);
	}
	if (!ret)
		ret = dts_state_export_snapshots(ex);
	if (!ret)
		ret = dts_state_export_cursors_stats(ex);
	if (!ret)
		ret = dts_state_export_exporter(out);
	if (!ret && atomic64_read(&dtfs_srv.used_bytes) !=
		     ex->budget_recomputed) {
		pr_warn_ratelimited("dtfs_srv: state export budget mismatch live=%lld recomputed=%llu\n",
				    atomic64_read(&dtfs_srv.used_bytes),
				    ex->budget_recomputed);
		ret = -EBUSY;
	}
	/* Append-only extension point (A13 H3): the extra record rides
	 * between STATS and END and participates in the normal accounting. */
	if (!ret && extra && extra->len)
		ret = dts_state_rec(out, extra->type, extra->flags,
				    extra->payload, extra->len);
	if (ret)
		return ret;
	memset(&end, 0, sizeof(end));
	end.rec_count = out->rec_count + 1;
	end.crc32 = crc32_le(~0U, out->buf + DTFS_SRV_STATE_HDR_BYTES,
			     out->len - DTFS_SRV_STATE_HDR_BYTES) ^ ~0U;
	/* the END record's own payload counts in the envelope and END totals */
	end.payload_bytes = out->payload_bytes + sizeof(end);
	ret = dts_state_rec(out, DTFS_SRV_REC_END, 0, &end, sizeof(end));
	if (ret)
		return ret;
	hdr = (struct dtfs_state_hdr *)out->buf;
	memset(hdr, 0, sizeof(*hdr));
	hdr->magic = DTFS_SRV_STATE_MAGIC;
	hdr->abi_major = DTFS_SRV_ABI_MAJOR;
	hdr->abi_minor = DTFS_SRV_ABI_MINOR;
	hdr->hdr_bytes = DTFS_SRV_STATE_HDR_BYTES;
	hdr->rec_count = out->rec_count;
	hdr->payload_bytes = out->payload_bytes;
	hdr->ns_gen = (u64)atomic64_read(&dtfs_srv.ns_gen);
	hdr->source_epoch = ex->source_epoch;
	hdr->source_build_id_hash = ex->build_id_hash;
	hdr->crc32 = crc32_le(~0U, out->buf + DTFS_SRV_STATE_HDR_BYTES,
			      out->len - DTFS_SRV_STATE_HDR_BYTES) ^ ~0U;
	hdr->flags = DTFS_SRV_STATE_F_FULL_BASE;
	return 0;
}

int dts_state_export_ext(dts_state_emit_fn emit, void *ctx, u64 source_epoch,
			 const struct dts_state_extra *extra)
{
	struct dts_state_export *ex;
	int ret;

	if (!emit)
		return -EINVAL;
	ex = kzalloc(sizeof(*ex), GFP_KERNEL);
	if (!ex)
		return -ENOMEM;
	xa_init(&ex->cid_set);
	xa_init(&ex->node_set);
	ex->source_epoch = source_epoch;
	dts_export_quiesce_pins(true);
	dts_chunk_flush_deferred();
	ret = dts_state_export_build(ex, extra);
	dts_export_quiesce_pins(false);
	if (!ret)
		ret = emit(ctx, ex->out.buf, ex->out.len);
	xa_destroy(&ex->cid_set);
	xa_destroy(&ex->node_set);
	kvfree(ex->out.buf);
	kfree(ex);
	return ret;
}

int dts_state_export(dts_state_emit_fn emit, void *ctx, u64 source_epoch)
{
	return dts_state_export_ext(emit, ctx, source_epoch, NULL);
}

int dts_state_find_handover_env(const void *buf, u32 len,
				const void **out_payload, u32 *out_len)
{
	const struct dtfs_state_hdr *hdr = buf;
	const struct dtfs_state_rec_hdr *rh;
	u32 at;

	if (!buf || !out_payload || !out_len || len < DTFS_SRV_STATE_HDR_BYTES ||
	    hdr->magic != DTFS_SRV_STATE_MAGIC ||
	    hdr->hdr_bytes != DTFS_SRV_STATE_HDR_BYTES)
		return -EINVAL;
	at = DTFS_SRV_STATE_HDR_BYTES;
	while (at + sizeof(*rh) <= len) {
		rh = (const struct dtfs_state_rec_hdr *)((const u8 *)buf + at);
		if (rh->len > len - at - sizeof(*rh))
			return -EPROTO;
		if (rh->type == DTFS_SRV_REC_HANDOVER_ENV) {
			const void *p = (const u8 *)buf + at + sizeof(*rh);
			u64 listener;
			u32 count;
			u64 epoch;
			int ret;

			if (!(rh->flags & DTFS_SRV_REC_F_OPTIONAL))
				return -EPROTO;
			ret = dtfs_state_handover_env_check(p, rh->len,
							    &listener, &count,
							    &epoch);
			if (ret)
				return ret;
			*out_payload = p;
			*out_len = rh->len;
			return 0;
		}
		if (rh->type == DTFS_SRV_REC_END)
			break;
		at += sizeof(*rh) + rh->len;
	}
	return -ENOENT;
}

struct dts_state_buf_sink {
	u8 *buf;
	u32 len;
};

static int dts_state_buf_emit(void *ctx, const void *buf, u32 len)
{
	struct dts_state_buf_sink *sink = ctx;
	u8 *copy;

	if (sink->buf)
		return -EEXIST;
	copy = kvzalloc(len, GFP_KERNEL);
	if (!copy)
		return -ENOMEM;
	memcpy(copy, buf, len);
	sink->buf = copy;
	sink->len = len;
	return 0;
}

int dts_state_export_to_buf(void **out_buf, u32 *out_len, u64 source_epoch)
{
	struct dts_state_buf_sink sink = { };
	int ret;

	if (!out_buf || !out_len)
		return -EINVAL;
	/* Rank 6: a non-SHA-256 chunk identity is not a durable object name.
	 * Refuse the whole stream up front instead of half-exporting it and
	 * failing on the first chunk record. */
	if (!dts_export_capable())
		return -EOPNOTSUPP;
	ret = dts_state_export(dts_state_buf_emit, &sink, source_epoch);
	if (ret) {
		kvfree(sink.buf);
		return ret;
	}
	*out_buf = sink.buf;
	*out_len = sink.len;
	return 0;
}

/* ================= import ================= */

struct dts_state_icid {
	u64 cid;
	u32 len;
	u32 refs;
	u64 meta;
	u64 mem;
	u32 mem_off;		/* CHUNK_MEM body offset, 0 = missing */
	u8 digest[32];
	u64 new_cid;
	bool stored;
};

struct dts_state_isnap {
	u64 seq;
	u64 root_ino;
	u64 created_ns;
	u64 inodes;
	u32 uid;
	u32 name_len;
	char name[DTS_STATE_SNAP_NAME_MAX];
};

#define DTS_STATE_MAX_MOUNTS 1024U
#define DTS_STATE_MAX_EXCL 256U

struct dts_state_import {
	const u8 *buf;
	u32 len;
	struct dtfs_state_hdr hdr;
	bool have_end, have_cursors, have_stats, have_slot, have_cfg;
	/* pass A state */
	struct xarray ino_set;
	struct xarray fh_set;
	struct xarray cid_index;	/* cid -> index + 1 */
	struct dts_state_icid *chunks;
	u32 n_chunks, cap_chunks;
	struct dts_tree_node_spec *tnodes;
	u32 n_tnodes, cap_tnodes;
	struct dts_tree_import_root *troots;
	u32 n_troots, cap_troots;
	struct dts_state_isnap *snaps;
	u32 n_snaps, cap_snaps;
	struct xarray snap_names;
	u64 mount_ids[DTS_STATE_MAX_MOUNTS];
	u32 n_mounts;
	u64 excl_roots[DTS_STATE_MAX_EXCL];
	u32 n_excl;
	u64 next_ino, lease_cursor, next_fh, dirent_seq;
	u64 stat_used, stat_inodes, stat_handles, stat_chunks, stat_chunk_bytes;
	bool have_used, have_stat_inodes, have_stat_handles;
	bool have_stat_chunks, have_stat_chunk_bytes;
	/* minor 3: exporter continuation record (OPTIONAL, at most one) */
	bool have_exporter;
	u32 exporter_off;
	u32 exporter_len;
	/* Inode space split for the cursor monotonicity check: next_ino only
	 * governs server-allocated inos (< DTFS_INO_LEASE_BASE); client-local
	 * ino leases live in [DTFS_INO_LEASE_BASE, lease_cursor) and are
	 * governed by lease_cursor (dtfs_srv.h DTS_MAX_INODES note). */
	u64 max_ino, max_leased_ino, max_fh, max_cookie;
	/* build state */
	u64 *built_inos;
	u32 n_built_inos, cap_built_inos;
	u32 n_zombies;		/* ZOMBIE records restored (diagnostics) */
	u64 *built_fhs;
	u32 n_built_fhs, cap_built_fhs;
	u64 *built_mounts;
	u32 n_built_mounts, cap_built_mounts;
	u64 *built_tombs;
	u32 n_built_tombs, cap_built_tombs;
	u32 *built_snap_idx;
	u32 n_built_snaps, cap_built_snaps;
};

static int dts_state_log_add(u64 **arr, u32 *n, u32 *cap, u64 v)
{
	if (*n == *cap) {
		u32 ncap = *cap ? *cap * 2 : 64;
		u64 *na = kvcalloc(ncap, sizeof(*na), GFP_KERNEL);

		if (!na)
			return -ENOMEM;
		memcpy(na, *arr, *n * sizeof(*na));
		kvfree(*arr);
		*arr = na;
		*cap = ncap;
	}
	(*arr)[(*n)++] = v;
	return 0;
}

static int dts_state_log_add32(u32 **arr, u32 *n, u32 *cap, u32 v)
{
	if (*n == *cap) {
		u32 ncap = *cap ? *cap * 2 : 64;
		u32 *na = kvcalloc(ncap, sizeof(*na), GFP_KERNEL);

		if (!na)
			return -ENOMEM;
		memcpy(na, *arr, *n * sizeof(*na));
		kvfree(*arr);
		*arr = na;
		*cap = ncap;
	}
	(*arr)[(*n)++] = v;
	return 0;
}

/* Walk the record stream; @fn sees every record body except the frame
 * envelope checks, which are done by the caller around the walk. */
typedef int (*dts_state_rec_fn)(struct dts_state_import *imp, u16 type,
				u16 flags, const u8 *p, u32 len, void *ctx);

static int dts_state_walk(struct dts_state_import *imp, dts_state_rec_fn fn,
			  void *ctx, u32 *seen, u64 *payload_seen,
			  u32 *crc_before_end, u32 *crc_all)
{
	u32 at = DTFS_SRV_STATE_HDR_BYTES;
	u32 crc = ~0U;
	u32 seen_n = 0;
	u64 payload = 0;
	bool ended = false;
	int ret;

	*seen = 0;
	*payload_seen = 0;
	while (at < imp->len) {
		const struct dtfs_state_rec_hdr *h;
		u32 len;

		if (imp->len - at < sizeof(*h))
			return -EPROTO;
		h = (const struct dtfs_state_rec_hdr *)(imp->buf + at);
		len = h->len;
		if (len > DTS_STATE_REC_MAX ||
		    imp->len - at - sizeof(*h) < len)
			return -EPROTO;
		if (ended)
			return -EPROTO;	/* records after END */
		if (h->type == DTFS_SRV_REC_END)
			*crc_before_end = crc ^ ~0U;
		crc = crc32_le(crc, imp->buf + at, sizeof(*h));
		crc = crc32_le(crc, imp->buf + at + sizeof(*h), len);
		ret = fn(imp, h->type, h->flags, imp->buf + at + sizeof(*h),
			 len, ctx);
		if (ret) {
			pr_warn("dtfs_srv: state verify: record type=0x%x flags=0x%x len=%u off=%u rc=%d\n",
				h->type, h->flags, len, at, ret);
			return ret;
		}
		at += sizeof(*h) + len;
		seen_n++;
		payload += len;
		if (h->type == DTFS_SRV_REC_END)
			ended = true;
	}
	if (!ended)
		return -EPROTO;
	*seen = seen_n;
	*payload_seen = payload;
	*crc_all = crc ^ ~0U;
	return 0;
}

static int dts_state_pass_collect(struct dts_state_import *imp, u16 type,
				  u16 flags, const u8 *p, u32 len, void *ctx)
{
	(void)ctx;
	(void)flags;
	switch (type) {
	case DTFS_SRV_REC_SLOT_INFO: {
		const struct dts_state_slot_info *i =
			(const struct dts_state_slot_info *)p;

		if (len != sizeof(*i))
			return -EPROTO;
		if (i->abi_major != DTFS_SRV_ABI_MAJOR)
			return -EPROTONOSUPPORT;
		if (i->abi_minor > DTFS_SRV_ABI_MINOR)
			return -EPROTONOSUPPORT;
		if (i->tree_gran != dts_tree_gran() ||
		    i->vermagic_hash !=
			    dts_state_hash64(utsname()->release,
					     strlen(utsname()->release)))
			return -EPROTO;
		imp->have_slot = true;
		return 0;
	}
	case DTFS_SRV_REC_CONFIG: {
		const struct dts_state_config *c =
			(const struct dts_state_config *)p;

		if (len != sizeof(*c))
			return -EPROTO;
		if (c->tree_gran != dts_tree_gran())
			return -EPROTO;
		imp->have_cfg = true;
		return 0;
	}
	case DTFS_SRV_REC_MOUNT: {
		const struct dts_state_mount *m = (const struct dts_state_mount *)p;
		u32 i;

		if (len != sizeof(*m) || !m->mount_id)
			return -EPROTO;
		if (imp->n_mounts >= DTS_STATE_MAX_MOUNTS)
			return -E2BIG;
		for (i = 0; i < imp->n_mounts; i++)
			if (imp->mount_ids[i] == m->mount_id)
				return -EEXIST;
		imp->mount_ids[imp->n_mounts++] = m->mount_id;
		if ((m->granted_flags & DTFS_CLAIM_GRANTED_EXCLUSIVE) &&
		    m->claim_root) {
			if (imp->n_excl >= DTS_STATE_MAX_EXCL)
				return -E2BIG;
			for (i = 0; i < imp->n_excl; i++)
				if (imp->excl_roots[i] == m->claim_root)
					return -EPROTO;	/* two exclusives */
			imp->excl_roots[imp->n_excl++] = m->claim_root;
		}
		return 0;
	}
	case DTFS_SRV_REC_TOMBSTONE:
		return len == sizeof(struct dts_state_tombstone) ? 0 : -EPROTO;
	case DTFS_SRV_REC_INODE: {
		const struct dts_state_inode *i = (const struct dts_state_inode *)p;

		if (len != sizeof(*i) || !i->ino || i->kind < 1 || i->kind > 7 ||
		    i->size > DTS_MAX_FILE_SIZE)
			return -EPROTO;
		if (xa_load(&imp->ino_set, i->ino))
			return -EEXIST;
		if (xa_err(xa_store(&imp->ino_set, i->ino, xa_mk_value(1),
				    GFP_KERNEL)))
			return -ENOMEM;
		/* Two independent ino budgets: a client-leased ino must be
		 * below lease_cursor, not below next_ino.  Comparing it with
		 * next_ino rejected every stream whose namespace held
		 * client-local inos (the 24.15 A13 old->new handover:
		 * next_ino=4 vs max ino 2^40+875 -> EPROTO). */
		if (i->ino >= DTFS_INO_LEASE_BASE) {
			if (i->ino > imp->max_leased_ino)
				imp->max_leased_ino = i->ino;
		} else if (i->ino > imp->max_ino) {
			imp->max_ino = i->ino;
		}
		return 0;
	}
	case DTFS_SRV_REC_DIRENT: {
		const struct dts_state_dirent *d =
			(const struct dts_state_dirent *)p;
		u32 nlen;

		if (len < sizeof(*d))
			return -EPROTO;
		nlen = d->name_len;
		if (nlen < 1 || nlen > DTS_NAME_MAX ||
		    len != sizeof(*d) + nlen)
			return -EPROTO;
		if (dts_name_valid((const char *)p + sizeof(*d), nlen))
			return -EPROTO;
		if (!d->child_ino)
			return -EPROTO;
		if (d->cookie > imp->max_cookie)
			imp->max_cookie = d->cookie;
		return 0;
	}
	case DTFS_SRV_REC_XATTR: {
		const struct dts_state_xattr *x =
			(const struct dts_state_xattr *)p;

		if (len < sizeof(*x) || !x->nlen || x->nlen > XATTR_NAME_MAX ||
		    x->vlen > XATTR_SIZE_MAX ||
		    len != sizeof(*x) + x->nlen + x->vlen)
			return -EPROTO;
		return 0;
	}
	case DTFS_SRV_REC_SYMLINK: {
		const struct dts_state_symlink *s =
			(const struct dts_state_symlink *)p;

		if (len < sizeof(*s) || s->len >= 4096 ||
		    len != sizeof(*s) + s->len)
			return -EPROTO;
		return 0;
	}
	case DTFS_SRV_REC_ZOMBIE:
		return len == sizeof(struct dts_state_zombie) ? 0 : -EPROTO;
	case DTFS_SRV_REC_HANDLE: {
		const struct dts_state_handle *h =
			(const struct dts_state_handle *)p;

		if (len != sizeof(*h) || !h->fh)
			return -EPROTO;
		if (xa_load(&imp->fh_set, h->fh))
			return -EEXIST;
		if (xa_err(xa_store(&imp->fh_set, h->fh, xa_mk_value(1),
				    GFP_KERNEL)))
			return -ENOMEM;
		if (h->fh > imp->max_fh)
			imp->max_fh = h->fh;
		return 0;
	}
	case DTFS_SRV_REC_CHUNK: {
		const struct dts_state_chunk *c = (const struct dts_state_chunk *)p;
		struct dts_state_icid *ic;

		if (len != sizeof(*c) || !c->cid || c->id_len != 32 ||
		    !c->len || c->len > DTFS_MAX_PAYLOAD || c->state == 2)
			return -EPROTO;
		if (xa_load(&imp->cid_index, c->cid))
			return -EEXIST;
		if (imp->n_chunks == imp->cap_chunks) {
			u32 cap = imp->cap_chunks ? imp->cap_chunks * 2 : 64;
			struct dts_state_icid *na =
				kvcalloc(cap, sizeof(*na), GFP_KERNEL);

			if (!na)
				return -ENOMEM;
			memcpy(na, imp->chunks,
			       imp->n_chunks * sizeof(*na));
			kvfree(imp->chunks);
			imp->chunks = na;
			imp->cap_chunks = cap;
		}
		if (xa_err(xa_store(&imp->cid_index, c->cid,
				    xa_mk_value(imp->n_chunks + 1),
				    GFP_KERNEL)))
			return -ENOMEM;
		ic = &imp->chunks[imp->n_chunks++];
		ic->cid = c->cid;
		ic->len = c->len;
		ic->refs = c->refs;
		ic->meta = c->meta_charge;
		ic->mem = c->mem_charge;
		memcpy(ic->digest, c->digest, 32);
		return 0;
	}
	case DTFS_SRV_REC_CHUNK_MEM: {
		const struct dts_state_chunk_mem *m =
			(const struct dts_state_chunk_mem *)p;
		struct dts_state_icid *ic;
		void *e;
		u32 idx;

		if (len < sizeof(*m))
			return -EPROTO;
		e = xa_load(&imp->cid_index, m->cid);
		if (!e)
			return -ENOENT;
		idx = (u32)xa_to_value(e) - 1;
		ic = &imp->chunks[idx];
		if (len != sizeof(*m) + m->len || m->len != ic->len ||
		    ic->mem_off)
			return -EPROTO;
		ic->mem_off = (u32)(p - imp->buf);
		return 0;
	}
	case DTFS_SRV_REC_CHUNK_DISK:
		/* v1 never transfers the local disk tier */
		return -EOPNOTSUPP;
	case DTFS_SRV_REC_DISK_TIER:
		if (len != sizeof(struct dts_state_disk_tier))
			return -EPROTO;
		return 0;
	case DTFS_SRV_REC_TREE_ROOT: {
		const struct dts_state_tree_root *r =
			(const struct dts_state_tree_root *)p;
		struct dts_tree_import_root *root;

		if (len != sizeof(*r) || !r->node_id)
			return -EPROTO;
		if (imp->n_troots == imp->cap_troots) {
			u32 cap = imp->cap_troots ? imp->cap_troots * 2 : 64;
			struct dts_tree_import_root *na =
				kvcalloc(cap, sizeof(*na), GFP_KERNEL);

			if (!na)
				return -ENOMEM;
			memcpy(na, imp->troots,
			       imp->n_troots * sizeof(*na));
			kvfree(imp->troots);
			imp->troots = na;
			imp->cap_troots = cap;
		}
		root = &imp->troots[imp->n_troots++];
		root->ino = r->ino;
		root->node_id = r->node_id;
		return 0;
	}
	case DTFS_SRV_REC_TREE_NODE: {
		const struct dts_state_tree_node *n =
			(const struct dts_state_tree_node *)p;
		struct dts_tree_node_spec *spec;
		u32 i;

		if (len != sizeof(*n) || !n->node_id ||
		    n->level >= DTS_TREE_MAX_HEIGHT ||
		    (n->level == 0) != (n->leaf != 0))
			return -EPROTO;
		if (imp->n_tnodes == imp->cap_tnodes) {
			u32 cap = imp->cap_tnodes ? imp->cap_tnodes * 2 : 1024;
			struct dts_tree_node_spec *na =
				kvcalloc(cap, sizeof(*na), GFP_KERNEL);

			if (!na)
				return -ENOMEM;
			memcpy(na, imp->tnodes,
			       imp->n_tnodes * sizeof(*na));
			kvfree(imp->tnodes);
			imp->tnodes = na;
			imp->cap_tnodes = cap;
		}
		spec = &imp->tnodes[imp->n_tnodes++];
		spec->id = n->node_id;
		spec->refs = n->refs;
		spec->level = n->level;
		spec->leaf = n->leaf;
		for (i = 0; i < DTS_TREE_FANOUT; i++)
			spec->slot[i] = n->slot[i];
		return 0;
	}
	case DTFS_SRV_REC_SNAPSHOT: {
		const struct dts_state_snapshot *s =
			(const struct dts_state_snapshot *)p;
		struct dts_state_isnap *snap;
		u64 hash;

		if (len < sizeof(*s) || !s->name_len ||
		    s->name_len >= DTS_STATE_SNAP_NAME_MAX ||
		    len != sizeof(*s) + s->name_len)
			return -EPROTO;
		if (dts_name_valid((const char *)p + sizeof(*s), s->name_len))
			return -EPROTO;
		hash = dts_state_hash64(p + sizeof(*s), s->name_len);
		if (xa_load(&imp->snap_names, hash))
			return -EEXIST;
		if (xa_err(xa_store(&imp->snap_names, hash, xa_mk_value(1),
				    GFP_KERNEL)))
			return -ENOMEM;
		if (imp->n_snaps == imp->cap_snaps) {
			u32 cap = imp->cap_snaps ? imp->cap_snaps * 2 : 16;
			struct dts_state_isnap *na =
				kvcalloc(cap, sizeof(*na), GFP_KERNEL);

			if (!na)
				return -ENOMEM;
			memcpy(na, imp->snaps, imp->n_snaps * sizeof(*na));
			kvfree(imp->snaps);
			imp->snaps = na;
			imp->cap_snaps = cap;
		}
		snap = &imp->snaps[imp->n_snaps++];
		snap->seq = s->seq;
		snap->root_ino = s->root_ino;
		snap->created_ns = s->created_ns;
		snap->inodes = s->inodes;
		snap->uid = s->uid;
		snap->name_len = s->name_len;
		memcpy(snap->name, p + sizeof(*s), s->name_len);
		return 0;
	}
	case DTFS_SRV_REC_CURSORS: {
		const struct dts_state_cursors *c =
			(const struct dts_state_cursors *)p;

		if (len != sizeof(*c))
			return -EPROTO;
		imp->next_ino = c->next_ino;
		imp->lease_cursor = c->lease_cursor;
		imp->next_fh = c->next_fh;
		imp->dirent_seq = c->dirent_seq;
		imp->have_cursors = true;
		return 0;
	}
	case DTFS_SRV_REC_EXPORT_STATE: {
		/* Minor-3 OPTIONAL exporter continuation state.  Fully
		 * validated here (framing, bounds versus this slot's
		 * exporter capacities, virgin-exporter precondition) so the
		 * build-phase restore cannot fail. */
		int ret;

		if (imp->have_exporter) {
			pr_warn("dtfs_srv: state verify: duplicate exporter record\n");
			return -EPROTO;
		}
		if (!(flags & DTFS_SRV_REC_F_OPTIONAL)) {
			pr_warn("dtfs_srv: state verify: exporter record lacks OPTIONAL\n");
			return -EPROTO;
		}
		ret = dts_export_state_check(p, len);
		if (ret) {
			pr_warn("dtfs_srv: state verify: exporter record rc=%d len=%u\n",
				ret, len);
			return ret;
		}
		imp->have_exporter = true;
		imp->exporter_off = (u32)(p - imp->buf);
		imp->exporter_len = len;
		return 0;
	}
	case DTFS_SRV_REC_STATS: {
		const struct dts_state_stat *s = (const struct dts_state_stat *)p;

		if (len != sizeof(*s))
			return -EPROTO;
		switch (s->id) {
		case DTS_STATE_STAT_USED_BYTES:
			imp->stat_used = s->value;
			imp->have_used = true;
			break;
		case DTS_STATE_STAT_INODES_LIVE:
			imp->stat_inodes = s->value;
			imp->have_stat_inodes = true;
			break;
		case DTS_STATE_STAT_HANDLES_LIVE:
			imp->stat_handles = s->value;
			imp->have_stat_handles = true;
			break;
		case DTS_STATE_STAT_CHUNK_COUNT:
			imp->stat_chunks = s->value;
			imp->have_stat_chunks = true;
			break;
		case DTS_STATE_STAT_CHUNK_BYTES:
			imp->stat_chunk_bytes = s->value;
			imp->have_stat_chunk_bytes = true;
			break;
		default:
			break;
		}
		imp->have_stats = true;
		return 0;
	}
	case DTFS_SRV_REC_END: {
		const struct dts_state_end *e = (const struct dts_state_end *)p;

		if (len != sizeof(*e) || imp->have_end)
			return -EPROTO;
		imp->have_end = true;
		return 0;
	}
	default:
		/* Unknown records are only skippable when marked OPTIONAL. */
		return (flags & DTFS_SRV_REC_F_OPTIONAL) ? 0 : -EOPNOTSUPP;
	}
}

/* pass B: reference closure + the budget equation inputs */
static int dts_state_pass_check(struct dts_state_import *imp, u16 type,
				u16 flags, const u8 *p, u32 len, void *ctx)
{
	u64 *budget = ctx;

	(void)flags;
	switch (type) {
	case DTFS_SRV_REC_INODE: {
		const struct dts_state_inode *i = (const struct dts_state_inode *)p;

		*budget += sizeof(struct dts_inode);
		(void)i;
		return 0;
	}
	case DTFS_SRV_REC_DIRENT: {
		const struct dts_state_dirent *d =
			(const struct dts_state_dirent *)p;

		if (!xa_load(&imp->ino_set, d->dir_ino) ||
		    !xa_load(&imp->ino_set, d->child_ino))
			return -ENOENT;
		*budget += sizeof(struct dts_dirent) + d->name_len + 1;
		return 0;
	}
	case DTFS_SRV_REC_XATTR: {
		const struct dts_state_xattr *x =
			(const struct dts_state_xattr *)p;

		if (!xa_load(&imp->ino_set, x->ino))
			return -ENOENT;
		*budget += roundup_pow_of_two((u64)x->nlen + x->vlen +
					      sizeof(struct dts_xattr));
		return 0;
	}
	case DTFS_SRV_REC_SYMLINK: {
		const struct dts_state_symlink *s =
			(const struct dts_state_symlink *)p;

		if (!xa_load(&imp->ino_set, s->ino))
			return -ENOENT;
		*budget += s->len + 1;
		return 0;
	}
	case DTFS_SRV_REC_ZOMBIE: {
		const struct dts_state_zombie *z =
			(const struct dts_state_zombie *)p;

		return xa_load(&imp->ino_set, z->ino) ? 0 : -ENOENT;
	}
	case DTFS_SRV_REC_HANDLE: {
		const struct dts_state_handle *h =
			(const struct dts_state_handle *)p;

		if (!xa_load(&imp->ino_set, h->ino))
			return -ENOENT;
		*budget += sizeof(struct dts_handle);
		return 0;
	}
	case DTFS_SRV_REC_CHUNK: {
		const struct dts_state_chunk *c = (const struct dts_state_chunk *)p;

		*budget += c->meta_charge + c->mem_charge;
		return 0;
	}
	case DTFS_SRV_REC_TREE_ROOT: {
		const struct dts_state_tree_root *r =
			(const struct dts_state_tree_root *)p;

		return xa_load(&imp->ino_set, r->ino) ? 0 : -ENOENT;
	}
	case DTFS_SRV_REC_SNAPSHOT: {
		const struct dts_state_snapshot *s =
			(const struct dts_state_snapshot *)p;

		return xa_load(&imp->ino_set, s->root_ino) ? 0 : -ENOENT;
	}
	default:
		return 0;
	}
}

static int dts_state_check_chunk_refs(struct dts_state_import *imp,
				      u32 *leaf_refs)
{
	u32 i, j;

	for (i = 0; i < imp->n_tnodes; i++) {
		const struct dts_tree_node_spec *n = &imp->tnodes[i];

		if (!n->leaf)
			continue;
		for (j = 0; j < DTS_TREE_FANOUT; j++) {
			void *e;
			u32 idx;

			if (!n->slot[j])
				continue;
			e = xa_load(&imp->cid_index, n->slot[j]);
			if (!e)
				return -ENOENT;
			idx = (u32)xa_to_value(e) - 1;
			leaf_refs[idx]++;
		}
	}
	for (i = 0; i < imp->n_chunks; i++)
		if (leaf_refs[i] != imp->chunks[i].refs)
			return -EPROTO;
	return 0;
}

static int dts_state_verify(struct dts_state_import *imp)
{
	struct dtfs_state_hdr *hdr = &imp->hdr;
	u32 seen = 0, crc_before_end = 0, crc_all = 0;
	u64 payload_seen = 0;
	u64 budget = 0;
	u32 *leaf_refs = NULL;
	u32 i;
	int ret;

	if (imp->len < DTFS_SRV_STATE_HDR_BYTES) {
		pr_warn("dtfs_srv: state verify: short stream\n");
		return -EPROTO;
	}
	memcpy(hdr, imp->buf, sizeof(*hdr));
	/* Version policy (frozen ABI): an importer accepts any source at the
	 * same major and minor <= its own (backward compatible), and rejects a
	 * newer minor (-EPROTONOSUPPORT, forward incompatible).  A minor <= 2
	 * source simply lacks the OPTIONAL minor-3 records; defaults are left
	 * virgin (see have_exporter below), so minor2 -> minor3 handovers
	 * import normally. */
	if (hdr->magic != DTFS_SRV_STATE_MAGIC ||
	    hdr->hdr_bytes != DTFS_SRV_STATE_HDR_BYTES ||
	    hdr->abi_major != DTFS_SRV_ABI_MAJOR ||
	    hdr->abi_minor > DTFS_SRV_ABI_MINOR || hdr->reserved) {
		pr_warn("dtfs_srv: state verify: envelope magic=%x hdr=%u abi=%u.%u res=%llu\n",
			hdr->magic, hdr->hdr_bytes, hdr->abi_major,
			hdr->abi_minor, (unsigned long long)hdr->reserved);
		return -EPROTONOSUPPORT;
	}
	xa_init(&imp->ino_set);
	xa_init(&imp->fh_set);
	xa_init(&imp->cid_index);
	xa_init(&imp->snap_names);
	ret = dts_state_walk(imp, dts_state_pass_collect, NULL, &seen,
			     &payload_seen, &crc_before_end, &crc_all);
	if (ret) {
		pr_warn("dtfs_srv: state verify: collect rc=%d\n", ret);
		return ret;
	}
	if (seen != hdr->rec_count || payload_seen != hdr->payload_bytes ||
	    hdr->crc32 != crc_all) {
		pr_warn("dtfs_srv: state verify: counts seen=%u/%u payload=%llu/%llu crc=%x/%x\n",
			seen, hdr->rec_count,
			(unsigned long long)payload_seen,
			(unsigned long long)hdr->payload_bytes,
			hdr->crc32, crc_all);
		return -EPROTO;
	}
	/* END record re-checks */
	{
		u32 at = DTFS_SRV_STATE_HDR_BYTES;
		const struct dts_state_end *end = NULL;

		while (at < imp->len) {
			const struct dtfs_state_rec_hdr *h =
				(const struct dtfs_state_rec_hdr *)(imp->buf + at);

			if (h->type == DTFS_SRV_REC_END)
				end = (const struct dts_state_end *)
					(imp->buf + at + sizeof(*h));
			at += sizeof(*h) + h->len;
		}
		if (!end || end->rec_count != seen ||
		    end->payload_bytes != payload_seen ||
		    end->crc32 != crc_before_end) {
			pr_warn("dtfs_srv: state verify: END mismatch\n");
			return -EPROTO;
		}
	}
	if (!imp->have_slot || !imp->have_cfg || !imp->have_end ||
	    !imp->have_cursors || !imp->have_stats) {
		pr_warn("dtfs_srv: state verify: missing records slot=%d cfg=%d end=%d curs=%d stats=%d\n",
			imp->have_slot, imp->have_cfg, imp->have_end,
			imp->have_cursors, imp->have_stats);
		return -EPROTO;
	}
	if (!imp->have_used || !imp->have_stat_inodes ||
	    !imp->have_stat_handles || !imp->have_stat_chunks ||
	    !imp->have_stat_chunk_bytes) {
		pr_warn("dtfs_srv: state verify: missing stat anchors\n");
		return -EPROTO;
	}
	/* pass B: references and the charge sum */
	ret = dts_state_walk(imp, dts_state_pass_check, &budget, &seen,
			     &payload_seen, &crc_before_end, &crc_all);
	if (ret) {
		pr_warn("dtfs_srv: state verify: references rc=%d\n", ret);
		return ret;
	}
	/* chunk reference equation */
	leaf_refs = kvcalloc(imp->n_chunks ? imp->n_chunks : 1,
			     sizeof(*leaf_refs), GFP_KERNEL);
	if (!leaf_refs)
		return -ENOMEM;
	ret = dts_state_check_chunk_refs(imp, leaf_refs);
	kvfree(leaf_refs);
	if (ret) {
		pr_warn("dtfs_srv: state verify: chunk refs rc=%d\n", ret);
		return ret;
	}
	/* every CHUNK has its payload */
	for (i = 0; i < imp->n_chunks; i++)
		if (!imp->chunks[i].mem_off) {
			pr_warn("dtfs_srv: state verify: chunk %llu without payload\n",
				(unsigned long long)imp->chunks[i].cid);
			return -EPROTO;
		}
	/* budget equation: the importer reuses the existing root inode
	 * charge, so the records must add up to the exported used_bytes. */
	{
		u64 expect_used;
		u32 inode_recs = 0, handle_recs = 0;
		u64 chunk_bytes = 0;
		u32 at = DTFS_SRV_STATE_HDR_BYTES;

		while (at < imp->len) {
			const struct dtfs_state_rec_hdr *h =
				(const struct dtfs_state_rec_hdr *)(imp->buf + at);
			const u8 *p = imp->buf + at + sizeof(*h);

			if (h->type == DTFS_SRV_REC_INODE)
				inode_recs++;
			else if (h->type == DTFS_SRV_REC_HANDLE)
				handle_recs++;
			else if (h->type == DTFS_SRV_REC_CHUNK) {
				const struct dts_state_chunk *c =
					(const struct dts_state_chunk *)p;

				chunk_bytes += c->len;
			}
			at += sizeof(*h) + h->len;
		}
		expect_used = budget;
		if (imp->stat_used != expect_used ||
		    imp->stat_inodes != inode_recs ||
		    imp->stat_handles != handle_recs ||
		    imp->stat_chunks != imp->n_chunks ||
		    imp->stat_chunk_bytes != chunk_bytes) {
			pr_warn("dtfs_srv: state verify: budget used=%llu/%llu inodes=%llu/%u handles=%llu/%u chunks=%llu/%u bytes=%llu/%llu\n",
				(unsigned long long)imp->stat_used,
				(unsigned long long)expect_used,
				(unsigned long long)imp->stat_inodes, inode_recs,
				(unsigned long long)imp->stat_handles,
				handle_recs,
				(unsigned long long)imp->stat_chunks,
				imp->n_chunks,
				(unsigned long long)imp->stat_chunk_bytes,
				(unsigned long long)chunk_bytes);
			return -EPROTO;
		}
	}
	/* Cursor monotonicity.  next_ino only has to stay ahead of the
	 * server-allocated inos; client-leased inos are bounded by
	 * lease_cursor instead (they live at >= DTFS_INO_LEASE_BASE). */
	if (imp->next_ino <= imp->max_ino ||
	    imp->next_fh <= imp->max_fh ||
	    imp->dirent_seq < imp->max_cookie ||
	    imp->lease_cursor < DTFS_INO_LEASE_BASE ||
	    imp->lease_cursor <= imp->max_leased_ino) {
		pr_warn("dtfs_srv: state verify: cursors next_ino=%llu max=%llu next_fh=%llu max=%llu dseq=%llu maxc=%llu lease=%llu maxlease=%llu\n",
			(unsigned long long)imp->next_ino,
			(unsigned long long)imp->max_ino,
			(unsigned long long)imp->next_fh,
			(unsigned long long)imp->max_fh,
			(unsigned long long)imp->dirent_seq,
			(unsigned long long)imp->max_cookie,
			(unsigned long long)imp->lease_cursor,
			(unsigned long long)imp->max_leased_ino);
		return -EPROTO;
	}
	return 0;
}

static int dts_state_require_empty(void)
{
	struct dts_inode *inode;
	unsigned long index = 0;
	u32 count = 0;

	if (!list_empty(&dtfs_srv.mounts) || !list_empty(&dtfs_srv.tombstones))
		return -EBUSY;
	if (!xa_empty(&dtfs_srv.handles))
		return -EBUSY;
	xa_for_each(&dtfs_srv.inodes, index, inode) {
		if (++count > 1)
			return -EBUSY;
	}
	if (!count)
		return -EBUSY;
	if (dts_chunk_stat_count() != 0)
		return -EBUSY;
	if (dts_snap_state_count() != 0)
		return -EBUSY;
	return 0;
}

/* ---------- build ---------- */

static int dts_state_build_inode(struct dts_state_import *imp,
				 const struct dts_state_inode *rec)
{
	struct dts_inode *inode;
	int ret = 0;

	if (rec->ino == dtfs_srv.root_ino) {
		inode = dts_inode_get_locked(rec->ino);
		if (!inode)
			return -ENOENT;
		mutex_lock(&inode->lock);
		inode->mode = rec->mode & 07777;
		inode->uid = rec->uid;
		inode->gid = rec->gid;
		inode->nlink = rec->nlink;
		inode->size = rec->size;
		inode->parent = rec->parent;
		inode->atime_ns = rec->atime_ns;
		inode->mtime_ns = rec->mtime_ns;
		inode->ctime_ns = rec->ctime_ns;
		inode->generation = rec->generation;
		mutex_unlock(&inode->lock);
		dts_inode_put(inode);
		return 0;
	}
	if (dts_budget_reserve(sizeof(*inode)))
		return -EBUSY;
	inode = kzalloc(sizeof(*inode), GFP_KERNEL);
	if (!inode) {
		dts_budget_release(sizeof(*inode));
		return -ENOMEM;
	}
	mutex_init(&inode->lock);
	refcount_set(&inode->refs, 1);
	INIT_LIST_HEAD(&inode->xattrs);
	inode->ino = rec->ino;
	inode->kind = rec->kind;
	inode->mode = rec->mode & 07777;
	inode->uid = rec->uid;
	inode->gid = rec->gid;
	inode->nlink = rec->nlink;
	inode->rdev = rec->rdev;
	inode->parent = rec->parent;
	inode->size = rec->size;
	inode->trunc_watermark = rec->trunc_watermark;
	inode->atime_ns = rec->atime_ns;
	inode->mtime_ns = rec->mtime_ns;
	inode->ctime_ns = rec->ctime_ns;
	inode->generation = rec->generation;
	inode->snap_owned = rec->flags & 1U;
	if (inode->kind == DTS_KIND_DIR) {
		INIT_LIST_HEAD(&inode->u.dir.entries);
		INIT_LIST_HEAD(&inode->u.dir.ck_entries);
	} else if (inode->kind == DTS_KIND_FIFO ||
		   inode->kind == DTS_KIND_SOCK) {
		xa_init(&inode->u.file.pages);
	} else if (inode->kind == DTS_KIND_REG) {
		/* A10-C1: REG inodes own the per-extent write-buffer list head; the
		 * tree is attached later by the TREE_ROOT import and starts with
		 * no buffered extents. */
		INIT_LIST_HEAD(&inode->u.reg.wbufs);
	}
	if (xa_err(xa_store(&dtfs_srv.inodes, inode->ino, inode,
			    GFP_KERNEL))) {
		dts_budget_release(sizeof(*inode));
		kfree(inode);
		return -ENOMEM;
	}
	atomic64_inc(&dtfs_srv.stats.inodes_live);
	ret = dts_state_log_add(&imp->built_inos, &imp->n_built_inos,
				&imp->cap_built_inos, inode->ino);
	if (ret) {
		xa_erase(&dtfs_srv.inodes, inode->ino);
		atomic64_dec(&dtfs_srv.stats.inodes_live);
		dts_budget_release(sizeof(*inode));
		kfree(inode);
	}
	return ret;
}


static int dts_state_walk_type(struct dts_state_import *imp, u16 want,
			       dts_state_rec_fn fn, void *ctx)
{
	u32 at = DTFS_SRV_STATE_HDR_BYTES;

	while (at < imp->len) {
		const struct dtfs_state_rec_hdr *h =
			(const struct dtfs_state_rec_hdr *)(imp->buf + at);
		int ret;

		if (h->type == want) {
			ret = fn(imp, h->type, h->flags,
				 imp->buf + at + sizeof(*h), h->len, ctx);
			if (ret)
				return ret;
		}
		at += sizeof(*h) + h->len;
	}
	return 0;
}

static int dts_state_cb_inode(struct dts_state_import *imp, u16 type, u16 flags,
			      const u8 *p, u32 len, void *ctx)
{
	(void)type;
	(void)flags;
	(void)len;
	(void)ctx;
	return dts_state_build_inode(imp, (const struct dts_state_inode *)p);
}

static int dts_state_cb_dirent(struct dts_state_import *imp, u16 type, u16 flags,
			       const u8 *p, u32 len, void *ctx)
{
	const struct dts_state_dirent *d = (const struct dts_state_dirent *)p;
	struct dts_inode *dir;
	int ret;

	(void)type;
	(void)flags;
	(void)len;
	(void)ctx;
	dir = dts_inode_get_locked(d->dir_ino);
	if (!dir)
		return -ENOENT;
	ret = dts_state_dirent_restore(dir, (const char *)p + sizeof(*d),
				       d->name_len, d->child_ino, d->cookie);
	dts_inode_put(dir);
	return ret;
}

static int dts_state_cb_xattr(struct dts_state_import *imp, u16 type, u16 flags,
			      const u8 *p, u32 len, void *ctx)
{
	const struct dts_state_xattr *x = (const struct dts_state_xattr *)p;
	struct dts_inode *inode;
	int ret;

	(void)type;
	(void)flags;
	(void)len;
	(void)ctx;
	inode = dts_inode_get_locked(x->ino);
	if (!inode)
		return -ENOENT;
	mutex_lock(&inode->lock);
	ret = dts_xattr_set(inode, (const char *)p + sizeof(*x), x->nlen,
			    p + sizeof(*x) + x->nlen, x->vlen, 0);
	mutex_unlock(&inode->lock);
	dts_inode_put(inode);
	return ret;
}

static int dts_state_cb_symlink(struct dts_state_import *imp, u16 type,
				u16 flags, const u8 *p, u32 len, void *ctx)
{
	const struct dts_state_symlink *s = (const struct dts_state_symlink *)p;
	struct dts_inode *inode;
	char *target;

	(void)type;
	(void)flags;
	(void)len;
	(void)ctx;
	inode = dts_inode_get_locked(s->ino);
	if (!inode)
		return -ENOENT;
	if (inode->kind != DTS_KIND_SYMLINK) {
		dts_inode_put(inode);
		return -EPROTO;
	}
	if (inode->u.symlink.target) {
		dts_inode_put(inode);
		return -EEXIST;
	}
	if (dts_budget_reserve(s->len + 1)) {
		dts_inode_put(inode);
		return -EBUSY;
	}
	target = kmalloc(s->len + 1, GFP_KERNEL);
	if (!target) {
		dts_budget_release(s->len + 1);
		dts_inode_put(inode);
		return -ENOMEM;
	}
	memcpy(target, p + sizeof(*s), s->len);
	target[s->len] = 0;
	inode->u.symlink.target = target;
	inode->u.symlink.len = s->len;
	dts_inode_put(inode);
	return 0;
}

static int dts_state_cb_zombie(struct dts_state_import *imp, u16 type,
			       u16 flags, const u8 *p, u32 len, void *ctx)
{
	const struct dts_state_zombie *z = (const struct dts_state_zombie *)p;

	(void)type;
	(void)flags;
	(void)len;
	int ret;

	(void)ctx;
	ret = dts_state_zombie_restore(z->ino, z->ttl_ms);
	if (!ret)
		imp->n_zombies++;
	return ret;
}

static int dts_state_cb_handle(struct dts_state_import *imp, u16 type,
			       u16 flags, const u8 *p, u32 len, void *ctx)
{
	const struct dts_state_handle *h = (const struct dts_state_handle *)p;
	int ret;

	(void)type;
	(void)flags;
	(void)len;
	(void)ctx;
	ret = dts_state_handle_restore(h->fh, h->ino, h->mount_id, h->uid,
				       h->open_flags, h->pin ? true : false);
	if (ret)
		return ret;
	return dts_state_log_add(&imp->built_fhs, &imp->n_built_fhs,
				 &imp->cap_built_fhs, h->fh);
}

static int dts_state_cb_mount(struct dts_state_import *imp, u16 type,
			      u16 flags, const u8 *p, u32 len, void *ctx)
{
	const struct dts_state_mount *m = (const struct dts_state_mount *)p;
	int ret;

	(void)type;
	(void)flags;
	(void)len;
	(void)ctx;
	ret = dts_state_mount_restore(m->mount_id, m->uid, m->claim_root,
				      m->claim_epoch, m->claim_flags,
				      m->granted_flags, m->owner_pid,
				      m->owner_pidns);
	if (ret)
		return ret;
	return dts_state_log_add(&imp->built_mounts, &imp->n_built_mounts,
				 &imp->cap_built_mounts, m->mount_id);
}

static int dts_state_cb_tombstone(struct dts_state_import *imp, u16 type,
				  u16 flags, const u8 *p, u32 len, void *ctx)
{
	const struct dts_state_tombstone *t =
		(const struct dts_state_tombstone *)p;
	int ret;

	(void)type;
	(void)flags;
	(void)len;
	(void)ctx;
	ret = dts_state_tombstone_restore(t->mount_id, t->ttl_ms);
	if (ret)
		return ret;
	return dts_state_log_add(&imp->built_tombs, &imp->n_built_tombs,
				 &imp->cap_built_tombs, t->mount_id);
}

static int dts_state_build_chunks(struct dts_state_import *imp)
{
	u32 i;
	int ret = 0;

	for (i = 0; i < imp->n_chunks; i++) {
		struct dts_state_icid *ic = &imp->chunks[i];
		const struct dts_state_chunk_mem *cm;
		const u8 *bytes;
		u8 id[32];
		u32 id_len = 0;
		int cerr = 0;
		u64 cid;

		cm = (const struct dts_state_chunk_mem *)
			(imp->buf + ic->mem_off);
		bytes = imp->buf + ic->mem_off + sizeof(*cm);
		cid = dts_chunk_store_err(bytes, ic->len, &cerr);
		if (!cid) {
			ret = cerr ? cerr : -ENOMEM;
			break;
		}
		ic->new_cid = cid;
		ic->stored = true;
		if (dts_chunk_ident_get(cid, id, &id_len) || id_len != 32 ||
		    memcmp(id, ic->digest, 32)) {
			ret = -EIO;
			break;
		}
	}
	return ret;
}

static int dts_state_build_trees(struct dts_state_import *imp)
{
	u32 i, j;
	int ret = 0;

	/* A namespace that holds no file data (an empty directory tree, an
	 * empty file) exports no tree roots or nodes.  dts_tree_state_import
	 * rejects an empty input (-EINVAL), and there is nothing to build, so
	 * skip node/root reconstruction when empty and still attach empty
	 * dts_tree containers to imported REG inodes below. */
	if (imp->n_tnodes || imp->n_troots) {
		for (i = 0; i < imp->n_tnodes; i++) {
			struct dts_tree_node_spec *n = &imp->tnodes[i];

			if (!n->leaf)
				continue;
			for (j = 0; j < DTS_TREE_FANOUT; j++) {
				void *e;
				u32 idx;

				if (!n->slot[j])
					continue;
				e = xa_load(&imp->cid_index, n->slot[j]);
				if (!e)
					return -ENOENT;
				idx = (u32)xa_to_value(e) - 1;
				if (!imp->chunks[idx].stored)
					return -EIO;
				n->slot[j] = imp->chunks[idx].new_cid;
			}
		}
		ret = dts_tree_state_import(imp->tnodes, imp->n_tnodes,
					    imp->troots, imp->n_troots);
		if (ret)
			return ret;
	}
	/* Empty or hole-only REG inodes emit no TREE_ROOT record (root_id=0),
	 * yet dts_file_{read,write,truncate} require inode->tree != NULL just
	 * like dts_alloc_inode() guarantees on creation.  Attach an empty
	 * dts_tree to every imported REG inode that still lacks one; rollback
	 * releases it via dts_state_drop_inode -> dts_inode_free_all. */
	for (i = 0; i < imp->n_built_inos; i++) {
		struct dts_inode *inode =
			dts_inode_get_locked(imp->built_inos[i]);

		if (!inode)
			continue;
		if (inode->kind == DTS_KIND_REG && !inode->tree)
			ret = dts_tree_create(inode);
		dts_inode_put(inode);
		if (ret)
			return ret;
	}
	return 0;
}

static void dts_state_apply_counters(struct dts_state_import *imp)
{
	u32 at = DTFS_SRV_STATE_HDR_BYTES;

	while (at < imp->len) {
		const struct dtfs_state_rec_hdr *h =
			(const struct dtfs_state_rec_hdr *)(imp->buf + at);

		if (h->type == DTFS_SRV_REC_STATS) {
			const struct dts_state_stat *s =
				(const struct dts_state_stat *)
				(imp->buf + at + sizeof(*h));

			switch (s->id) {
			case DTS_STATE_STAT_AUTH:
				atomic64_add(s->value, &dtfs_srv.stats.auth);
				break;
			case DTS_STATE_STAT_AUTH_FAIL:
				atomic64_add(s->value,
					     &dtfs_srv.stats.auth_fail);
				break;
			case DTS_STATE_STAT_LOOKUP:
				atomic64_add(s->value, &dtfs_srv.stats.lookup);
				break;
			case DTS_STATE_STAT_GETATTR:
				atomic64_add(s->value, &dtfs_srv.stats.getattr);
				break;
			case DTS_STATE_STAT_READDIR:
				atomic64_add(s->value, &dtfs_srv.stats.readdir);
				break;
			case DTS_STATE_STAT_CREATE:
				atomic64_add(s->value, &dtfs_srv.stats.create);
				break;
			case DTS_STATE_STAT_OPEN:
				atomic64_add(s->value, &dtfs_srv.stats.open);
				break;
			case DTS_STATE_STAT_CLOSE:
				atomic64_add(s->value, &dtfs_srv.stats.close);
				break;
			case DTS_STATE_STAT_READ_OPS:
				atomic64_add(s->value,
					     &dtfs_srv.stats.read_ops);
				break;
			case DTS_STATE_STAT_READ_BYTES:
				atomic64_add(s->value,
					     &dtfs_srv.stats.read_bytes);
				break;
			case DTS_STATE_STAT_WRITE_OPS:
				atomic64_add(s->value,
					     &dtfs_srv.stats.write_ops);
				break;
			case DTS_STATE_STAT_WRITE_BYTES:
				atomic64_add(s->value,
					     &dtfs_srv.stats.write_bytes);
				break;
			case DTS_STATE_STAT_SETATTR:
				atomic64_add(s->value, &dtfs_srv.stats.setattr);
				break;
			case DTS_STATE_STAT_UNLINK:
				atomic64_add(s->value, &dtfs_srv.stats.unlink);
				break;
			case DTS_STATE_STAT_RENAME:
				atomic64_add(s->value, &dtfs_srv.stats.rename);
				break;
			case DTS_STATE_STAT_LINK:
				atomic64_add(s->value, &dtfs_srv.stats.link);
				break;
			case DTS_STATE_STAT_SYMLINK:
				atomic64_add(s->value, &dtfs_srv.stats.symlink);
				break;
			case DTS_STATE_STAT_CLAIM:
				atomic64_add(s->value, &dtfs_srv.stats.claim);
				break;
			case DTS_STATE_STAT_HEARTBEAT:
				atomic64_add(s->value,
					     &dtfs_srv.stats.heartbeat);
				break;
			case DTS_STATE_STAT_ENDMOUNT:
				atomic64_add(s->value,
					     &dtfs_srv.stats.endmount);
				break;
			case DTS_STATE_STAT_JOURNAL_BATCHES:
				atomic64_add(s->value,
					     &dtfs_srv.stats.journal_batches);
				break;
			case DTS_STATE_STAT_JOURNAL_ITEMS:
				atomic64_add(s->value,
					     &dtfs_srv.stats.journal_items);
				break;
			case DTS_STATE_STAT_INO_LEASES:
				atomic64_add(s->value,
					     &dtfs_srv.stats.ino_leases);
				break;
			case DTS_STATE_STAT_SNAPSHOT_CREATES:
				atomic64_add(s->value,
					     &dtfs_srv.stats.snapshot_creates);
				break;
			case DTS_STATE_STAT_SNAPSHOT_CLONES:
				atomic64_add(s->value,
					     &dtfs_srv.stats.snapshot_clones);
				break;
			case DTS_STATE_STAT_SNAPSHOT_DELETES:
				atomic64_add(s->value,
					     &dtfs_srv.stats.snapshot_deletes);
				break;
			default:
				break;
			}
		}
		at += sizeof(*h) + h->len;
	}
}

static void dts_state_import_release(struct dts_state_import *imp)
{
	u32 i;

	/* snapshots first: their registry pins keep subtree roots alive */
	for (i = 0; i < imp->n_built_snaps; i++) {
		struct dts_state_isnap *s =
			&imp->snaps[imp->built_snap_idx[i]];
		u8 out[32];
		u32 olen = 0;

		dts_snap_delete(0, s->name, s->name_len, out, &olen);
	}
	for (i = 0; i < imp->n_built_mounts; i++)
		dts_mount_reclaim(imp->built_mounts[i], false, false);
	for (i = 0; i < imp->n_built_tombs; i++)
		dts_state_tombstone_drop(imp->built_tombs[i]);
	down_write(&dtfs_srv.ns_lock);
	for (i = 0; i < imp->n_built_fhs; i++)
		dts_state_handle_drop(imp->built_fhs[i]);
	for (i = imp->n_built_inos; i-- > 0; )
		dts_state_drop_inode(imp->built_inos[i]);
	up_write(&dtfs_srv.ns_lock);
	/* Trees were released with their inodes; drop the store's own chunk
	 * references taken by dts_state_build_chunks(). */
	for (i = 0; i < imp->n_chunks; i++)
		if (imp->chunks[i].stored)
			dts_chunk_put(imp->chunks[i].new_cid);
}

static void dts_state_import_free(struct dts_state_import *imp)
{
	xa_destroy(&imp->ino_set);
	xa_destroy(&imp->fh_set);
	xa_destroy(&imp->cid_index);
	xa_destroy(&imp->snap_names);
	kvfree(imp->chunks);
	kvfree(imp->tnodes);
	kvfree(imp->troots);
	kvfree(imp->snaps);
	kvfree(imp->built_inos);
	kvfree(imp->built_fhs);
	kvfree(imp->built_mounts);
	kvfree(imp->built_tombs);
	kvfree(imp->built_snap_idx);
	kvfree(imp);
}

int dts_state_import(const void *buf, u32 len)
{
	struct dts_state_import *imp;
	bool ns_held = false;
	u32 i;
	int ret;

	/* Frozen minor-3 exporter handover record (dtfs_srv_state.h): the
	 * layout travels between independently built slots, so pin its size
	 * (compile-time; no runtime effect). */
	BUILD_BUG_ON(sizeof(struct dts_state_export_tomb) != 16);
	BUILD_BUG_ON(sizeof(struct dts_state_exporter) != 60);

	if (!buf || len < DTFS_SRV_STATE_HDR_BYTES ||
	    len > (64U * 1024U * 1024U))
		return -EINVAL;
	/* Rank 6: this server cannot recompute a durable (SHA-256) identity, so
	 * a handover stream cannot be resumed here; fail closed up front. */
	if (!dts_export_capable())
		return -EOPNOTSUPP;
	imp = kvzalloc(sizeof(*imp), GFP_KERNEL);
	if (!imp)
		return -ENOMEM;
	imp->buf = buf;
	imp->len = len;
	ret = dts_state_verify(imp);
	if (ret)
		goto out_free;
	/* emptiness first: nothing may be created before it is proven */
	down_write(&dtfs_srv.ns_lock);
	ret = dts_state_require_empty();
	up_write(&dtfs_srv.ns_lock);
	if (ret)
		goto out_free;
	/* mounts and tombstones are self-locking and must precede ns_lock */
	ret = dts_state_walk_type(imp, DTFS_SRV_REC_MOUNT,
				  dts_state_cb_mount, NULL);
	if (!ret)
		ret = dts_state_walk_type(imp, DTFS_SRV_REC_TOMBSTONE,
					  dts_state_cb_tombstone, NULL);
	if (!ret)
		ret = dts_state_build_chunks(imp);
	if (!ret) {
		down_write(&dtfs_srv.ns_lock);
		ns_held = true;
		if (!ret)
			ret = dts_state_walk_type(imp, DTFS_SRV_REC_INODE,
						  dts_state_cb_inode, NULL);
		if (!ret)
			ret = dts_state_walk_type(imp, DTFS_SRV_REC_DIRENT,
						  dts_state_cb_dirent, NULL);
		if (!ret)
			ret = dts_state_walk_type(imp, DTFS_SRV_REC_XATTR,
						  dts_state_cb_xattr, NULL);
		if (!ret)
			ret = dts_state_walk_type(imp, DTFS_SRV_REC_SYMLINK,
						  dts_state_cb_symlink, NULL);
		if (!ret)
			ret = dts_state_walk_type(imp, DTFS_SRV_REC_ZOMBIE,
						  dts_state_cb_zombie, NULL);
		if (!ret)
			ret = dts_state_walk_type(imp, DTFS_SRV_REC_HANDLE,
						  dts_state_cb_handle, NULL);
		if (!ret)
			ret = dts_state_build_trees(imp);
		if (!ret) {
			dtfs_srv.next_ino = imp->next_ino;
			atomic64_set(&dtfs_srv.lease_cursor, imp->lease_cursor);
			dtfs_srv.next_fh = imp->next_fh;
			atomic64_set(&dtfs_srv.dirent_seq, imp->dirent_seq);
			atomic64_set(&dtfs_srv.ns_gen, imp->hdr.ns_gen);
		}
		up_write(&dtfs_srv.ns_lock);
		ns_held = false;
	}
	if (!ret) {
		/* Snapshots self-lock (dts_snap_lock -> ns_lock read). */
		for (i = 0; i < imp->n_snaps && !ret; i++) {
			struct dts_state_isnap *s = &imp->snaps[i];

			ret = dts_snap_state_import(s->seq, s->root_ino,
						    s->created_ns,
						    s->inodes, s->uid,
						    s->name, s->name_len);
			if (!ret) {
				ret = dts_state_log_add32(
					&imp->built_snap_idx,
					&imp->n_built_snaps,
					&imp->cap_built_snaps, i);
			}
		}
	}
	if (!ret && imp->have_exporter) {
		/* Minor-3 exporter continuation state (validated in pass A):
		 * restore it before the slot becomes READY so the successor
		 * continues the same export stream (same epoch, resumed seq).
		 * The queued-inode dirty bits need ns_lock for writing; every
		 * step after this point is infallible, so a failed import can
		 * never leave a half-restored exporter behind.
		 *
		 * A minor <= 2 source carries no such record: have_exporter
		 * stays false and this slot's exporter remains virgin, i.e. it
		 * starts a new lineage and the reader re-baselines.  That is
		 * the defined compatibility outcome, not a failure. */
		down_write(&dtfs_srv.ns_lock);
		dts_export_state_restore(imp->buf + imp->exporter_off,
					 imp->exporter_len);
		up_write(&dtfs_srv.ns_lock);
	}
	if (!ret)
		dts_state_apply_counters(imp);
	if (!ret) {
		/* The trees now own the chunk references; drop the store's. */
		for (i = 0; i < imp->n_chunks; i++)
			if (imp->chunks[i].stored) {
				dts_chunk_put(imp->chunks[i].new_cid);
				imp->chunks[i].stored = false;
			}
		pr_info("dtfs_srv: state import complete: %u inodes, %u handles, %u chunks, %u snapshots, %u tree nodes, %u zombies\n",
			imp->n_built_inos, imp->n_built_fhs, imp->n_chunks,
			imp->n_built_snaps, imp->n_tnodes, imp->n_zombies);
		dts_state_import_free(imp);
		return 0;
	}
	if (ns_held)
		up_write(&dtfs_srv.ns_lock);
	dts_state_import_release(imp);
	pr_warn("dtfs_srv: state import failed rc=%d, rolled back\n", ret);
out_free:
	dts_state_import_free(imp);
	return ret;
}
