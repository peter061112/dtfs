/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * DTFS server state export/import v1 (A13 H2): the versioned,
 * length-delimited record stream that carries a slot's whole FS state from
 * one whole-module slot to another (design doc/design/srv-hot-upgrade.md
 * §4.4 and Appendix A; frozen envelope/record headers in dtfs_srv_abi.h).
 *
 * Scope of v1 (this implementation):
 * - SLOT_INFO/CONFIG identity, mounts with claims, tombstones, the whole
 *   namespace (inodes, dirents with stable cookies, xattrs, symlinks,
 *   zombies), open handles, the COW extent graph with sharing preserved
 *   (TREE_ROOT/TREE_NODE, chunk leaves by exported cid), chunk descriptors
 *   and payload BYTES (CHUNK/CHUNK_MEM), the volatile snapshot registry,
 *   allocator cursors and cumulative counters.
 * - Payloads travel by value in CHUNK_MEM (granules are <= tree_gran <=
 *   1 MiB): the arbiter token path of the design (handles to kvmalloc'd
 *   payloads that survive the exporting module) needs the arbiter's handle
 *   table with ownership transfer at COMMIT and is deferred; by-value
 *   transfer is self-contained and lets two independent module instances
 *   exchange state in the H2 gate.
 * - The local disk tier is NOT transferable by value (chunks.bin file +
 *   gen_pool are OS objects tied to the exporting module's lifetime): an
 *   export with the tier enabled fails closed with -EOPNOTSUPP until the
 *   arbiter handle path lands.  CHUNK_DISK/DISK_TIER records exist so a
 *   tier-disabled export stays explicit.
 *
 * Import validates the stream completely before building anything:
 * envelope/version/CRC/END, reference closure, refcount equations
 * (chunk refs == tree leaf references; node refs == parent references +
 * root references), the budget equation (re-charged totals must equal the
 * exported STATS.used_bytes), cursor monotonicity and claim consistency.
 * A failed build rolls its objects back and leaves the slot empty.
 *
 * All fields are little-endian; structs are packed and appended with the
 * per-record tail (names/targets/values/bytes) defined below.
 */
#ifndef DTFS_SRV_STATE_H
#define DTFS_SRV_STATE_H

#include <linux/types.h>

#include "dtfs_srv_abi.h"

/* ---- record payloads (packed, little-endian) ---- */

/* Hard bound for one record payload in the state stream (enforced by the
 * exporter and the importer). */
#define DTS_STATE_REC_MAX (2U * 1024U * 1024U)

struct dts_state_slot_info {
	__u32 abi_major;
	__u32 abi_minor;
	__u32 tree_gran;
	__u32 tree_height;
	__u64 build_id_hash;	/* 64-bit digest of build_id */
	__u64 vermagic_hash;
	__u64 srcversion_hash;
	char build_id[DTFS_SRV_ABI_BUILD_ID_BYTES];
} __packed;

struct dts_state_config {
	__u64 tree_gran;
	__u64 max_bytes;
	__u64 cap_bytes;
	__u64 statfs_bytes;
	__u64 cache_bytes;
	__u64 min_free;
	__u64 index_bytes;
	__u32 max_conns;
	__u32 pressure_wait_ms;
	__u32 zombie_grace_ms;
	__u32 io_timeout_ms;
	__u32 caps_clear;
	__u32 flags;
	__u32 listener_port;
	__u32 reserved;
} __packed;

struct dts_state_mount {
	__u64 mount_id;
	__u64 claim_root;
	__u64 claim_epoch;
	__u64 owner_pidns;
	__u64 idle_ms;
	__u32 uid;
	__u32 claim_flags;
	__u32 granted_flags;
	__u32 owner_pid;
} __packed;

struct dts_state_tombstone {
	__u64 mount_id;
	__u32 ttl_ms;
	__u32 reserved;
} __packed;

/* flags bit0 = snap_owned */
struct dts_state_inode {
	__u64 ino;
	__u64 parent;
	__u64 size;
	__u64 trunc_watermark;
	__u64 atime_ns;
	__u64 mtime_ns;
	__u64 ctime_ns;
	__u64 generation;
	__u32 kind;
	__u32 mode;
	__u32 uid;
	__u32 gid;
	__u32 nlink;
	__u32 rdev;
	__u32 zombie_ttl_ms;
	__u32 flags;
} __packed;

struct dts_state_dirent {
	__u64 dir_ino;
	__u64 child_ino;
	__u64 cookie;
	__u32 name_len;
	__u32 reserved;
	/* name bytes follow */
} __packed;

struct dts_state_xattr {
	__u64 ino;
	__u16 nlen;
	__u16 vlen;
	__u32 reserved;
	/* name then value follow */
} __packed;

struct dts_state_symlink {
	__u64 ino;
	__u32 len;
	__u32 reserved;
	/* target bytes follow */
} __packed;

struct dts_state_zombie {
	__u64 ino;
	__u32 ttl_ms;
	__u32 reserved;
} __packed;

struct dts_state_handle {
	__u64 fh;
	__u64 ino;
	__u64 mount_id;
	__u32 uid;
	__u32 open_flags;
	__u32 pin;
	__u32 reserved;
} __packed;

struct dts_state_tree_root {
	__u64 ino;
	__u64 node_id;
	__u32 height;
	__u32 reserved;
} __packed;

/* slot[] holds child node ids (inner levels) or the exporting slot's chunk
 * cids (leaves); the importer maps leaves through the chunk table. */
struct dts_state_tree_node {
	__u64 node_id;
	__u32 refs;
	__u8 level;
	__u8 leaf;
	__u16 reserved;
	__u64 slot[16];
} __packed;

/* state: enum dts_chunk_state of the exporting slot (0 DIRTY, 1 CLEAN,
 * 2 ON_DISK, 3 MEM_ONLY); by-value import restores DIRTY = 1 CLEAN since
 * the payload is present and there is nothing to write back. */
struct dts_state_chunk {
	__u64 cid;
	__u8 digest[32];
	__u32 id_len;
	__u32 len;
	__u32 refs;
	__u32 state;
	__u64 meta_charge;
	__u64 mem_charge;
} __packed;

struct dts_state_chunk_mem {
	__u64 cid;
	__u32 len;
	__u32 reserved;
	/* payload bytes follow */
} __packed;

struct dts_state_chunk_disk {
	__u64 cid;
	__u64 disk_off;
	__u32 len;
	__u32 reserved;
} __packed;

/* enabled == 0: the exporting slot had no disk tier, the importer must not
 * enable one. */
struct dts_state_disk_tier {
	__u32 enabled;
	__u32 reserved;
} __packed;

/*
 * A13 ABI minor 3 append: the KEP exporter's per-module continuation state
 * (OPTIONAL record DTFS_SRV_REC_EXPORT_STATE, emitted between STATS and
 * END).  Carrying it lets a whole-module slot switch continue the export
 * stream instead of forcing a fresh baseline:
 *   - epoch: the kernel export epoch id stamped into EPOCH.aux; the
 *     successor publishes the SAME lineage id (generation continuity);
 *   - next_seq + the retained-group seq markers (oldest_retained is derived
 *     from them and cross-checked), so a reader that consumed everything the
 *     exporter produced can resume (IOC_CHECKPOINT RESUME) on the new slot;
 *   - the dirty-inode queue and tombstone ring, so changes that were queued
 *     but not yet emitted before the handover still reach the reader;
 *   - the durable-ack digest set, capped at DTS_STATE_EXPORT_DURABLE_MAX
 *     entries (tail entries beyond the cap are dropped: a false negative
 *     only re-uploads idempotent content, design §1.6);
 *   - degraded-stream flags (baseline_required / pending snapshot battery).
 *
 * When the exporting slot still had a checkpoint reader attached, the
 * exporter does not transfer its queues (the reader's in-flight group is not
 * representable); the record then carries only the epoch with
 * flags=BASELINE_REQUIRED and next_seq=0, so the successor answers -ENODATA
 * and the reader re-baselines under the SAME epoch.
 *
 * A source slot at ABI minor < 3 emits no such record; the importer leaves
 * its exporter virgin (new lineage, the reader must re-baseline).
 *
 * Body tails, in order: queue_len x __u64 ino, tomb_len x
 * struct dts_state_export_tomb, pending_len x __u64 last_seq, durable_len x
 * 32-byte SHA-256 digests.
 */
#define DTS_STATE_EXPORT_DURABLE_MAX 16384U
#define DTS_STATE_EXPORT_F_BASELINE_REQUIRED (1U << 0)
#define DTS_STATE_EXPORT_F_SNAP_DIRTY (1U << 1)

struct dts_state_export_tomb {
	__u64 ino;
	__u64 generation;
} __packed;

struct dts_state_exporter {
	__u64 epoch;
	__u64 next_seq;
	__u64 oldest_retained;
	__u32 queue_len;
	__u32 tomb_len;
	__u32 pending_len;
	__u32 durable_len;
	__u32 qcap;		/* exporting slot's capacities: self-check */
	__u32 tcap;
	__u32 pcap;
	__u32 flags;		/* DTS_STATE_EXPORT_F_* */
	__u32 reserved;
} __packed;

struct dts_state_snapshot {
	__u64 seq;
	__u64 root_ino;
	__u64 created_ns;
	__u64 inodes;
	__u32 uid;
	__u32 name_len;
	/* name bytes follow */
} __packed;

struct dts_state_cursors {
	__u64 next_ino;
	__u64 lease_cursor;
	__u64 next_fh;
	__u64 dirent_seq;
} __packed;

/* cumulative counter ids of the STATS record (values only; ids are frozen) */
enum dts_state_stat_id {
	DTS_STATE_STAT_AUTH = 1,
	DTS_STATE_STAT_AUTH_FAIL,
	DTS_STATE_STAT_LOOKUP,
	DTS_STATE_STAT_GETATTR,
	DTS_STATE_STAT_READDIR,
	DTS_STATE_STAT_CREATE,
	DTS_STATE_STAT_OPEN,
	DTS_STATE_STAT_CLOSE,
	DTS_STATE_STAT_READ_OPS,
	DTS_STATE_STAT_READ_BYTES,
	DTS_STATE_STAT_WRITE_OPS,
	DTS_STATE_STAT_WRITE_BYTES,
	DTS_STATE_STAT_SETATTR,
	DTS_STATE_STAT_UNLINK,
	DTS_STATE_STAT_RENAME,
	DTS_STATE_STAT_LINK,
	DTS_STATE_STAT_SYMLINK,
	DTS_STATE_STAT_CLAIM,
	DTS_STATE_STAT_HEARTBEAT,
	DTS_STATE_STAT_ENDMOUNT,
	DTS_STATE_STAT_JOURNAL_BATCHES,
	DTS_STATE_STAT_JOURNAL_ITEMS,
	DTS_STATE_STAT_INO_LEASES,
	DTS_STATE_STAT_SNAPSHOT_CREATES,
	DTS_STATE_STAT_SNAPSHOT_CLONES,
	DTS_STATE_STAT_SNAPSHOT_DELETES,
	DTS_STATE_STAT_USED_BYTES,	/* budget equation anchor */
	DTS_STATE_STAT_INODES_LIVE,
	DTS_STATE_STAT_HANDLES_LIVE,
	DTS_STATE_STAT_CHUNK_COUNT,
	DTS_STATE_STAT_CHUNK_BYTES,
	__DTS_STATE_STAT_MAX,
};

struct dts_state_stat {
	__u32 id;
	__u32 reserved;
	__u64 value;
} __packed;

struct dts_state_end {
	__u32 rec_count;
	__u32 crc32;
	__u64 payload_bytes;
} __packed;

/* ---- entry points (dtfs_srv_state.c) ---- */

/* Append bytes to the export sink; return 0 or a negative errno. */
typedef int (*dts_state_emit_fn)(void *ctx, const void *buf, __u32 len);

/* One extra record emitted between STATS and END (A13 H3 uses it for the
 * HANDOVER_ENV record).  @payload is borrowed; the exporter copies it and
 * counts it in rec_count/payload_bytes/CRC like any other record. */
struct dts_state_extra {
	__u16 type;
	__u16 flags;
	__u32 len;
	const void *payload;
};

/* Serialize the whole slot state.  The caller must have parked the slot
 * (no dispatch); the exporter additionally holds ns_lock for reading while
 * it walks the namespace, so concurrent namespace mutations are excluded
 * and per-inode data is taken under inode->lock.  @source_epoch goes into
 * the envelope. */
int dts_state_export(dts_state_emit_fn emit, void *ctx, __u64 source_epoch);

/* Same, with one extra record (e.g. DTFS_SRV_REC_HANDOVER_ENV) appended
 * after STATS and before END. */
int dts_state_export_ext(dts_state_emit_fn emit, void *ctx, __u64 source_epoch,
			 const struct dts_state_extra *extra);

/* Validate and rebuild state from a v1 stream into this slot.  The slot
 * must be empty (fresh module: only the root inode, no mounts/handles/
 * chunks/snapshots).  Returns 0 with a fully validated import, or a
 * negative errno with the slot left empty (rollback). */
int dts_state_import(const void *buf, __u32 len);

/* Convenience for the /dev test surface: export into a kvmalloc'd buffer
 * (caller kvfree()s) and import from a user-copied buffer. */
int dts_state_export_to_buf(void **out_buf, u32 *out_len, u64 source_epoch);

/* Locate the HANDOVER_ENV record inside an exported stream (the importer
 * skips it as an OPTIONAL record).  On success @out_payload/@out_len point
 * INTO @buf and stay valid while the buffer lives; -ENOENT when the stream
 * carries no env record; -EPROTO/-EINVAL when the framing is broken or the
 * record fails dtfs_state_handover_env_check(). */
int dts_state_find_handover_env(const void *buf, u32 len,
				const void **out_payload, u32 *out_len);

#endif /* DTFS_SRV_STATE_H */
