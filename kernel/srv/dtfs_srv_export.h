/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * DTFS kernel export protocol (KEP) v1 — the stable metadata view and
 * pending-content export consumed by the Rust control plane for BOS
 * checkpointing (design: doc/design/srv-kernel-bos-export.md, milestone K1).
 *
 * The stream is read from /dev/dtfs_srv with export class CHECKPOINT: each
 * read(2) returns one record (the device's 16-byte export frame header,
 * then one KEP record).  A record is a 52-byte big-endian header followed by
 * a type-specific body; `payload_len` covers only the body and `crc32` is
 * crc32 (IEEE) over the body bytes.  Multi-byte fields are big-endian like
 * DTF1.
 *
 * Consistency model (v1):
 * - `seq` is a global monotonic record sequence; the reader's cursor is the
 *   last consumed seq (IOC_EXPORT_ACK advances retention).
 * - `generation` is ns_gen at capture time and is advisory (conservative).
 * - The kernel export epoch id (A13): a nonzero per-exporter-instance
 *   lineage id stamped into the EPOCH record's header `aux` field (the
 *   24-byte body is unchanged so v1 consumers keep parsing; see
 *   DTFS_KEP_LAYOUT_EPOCH for the layout identity that travels in the
 *   body).  The id comes from the control plane's activation epoch
 *   (arbiter start()/activate()); a whole-module hot-upgrade handover
 *   inherits it through the H2 state stream, so the publisher observes the
 *   same epoch across a slot switch instead of a fresh, epoch-less
 *   baseline.  A cold module load derives a new id (module parameter
 *   export_epoch when pinned, otherwise a per-load fallback).
 * - A BASELINE stream starts with EPOCH, walks every inode of the namespace
 *   in ascending ino order emitting NODE (+ its DIRENT_ADD / EXTENT
 *   records), then one SNAP battery (the complete live volatile-snapshot
 *   registry), then BASELINE_END.  Absolute records make re-application
 *   idempotent; generation ordering on NODE/EXTENT lets a consumer keep the
 *   newest.
 * - The incremental stream after a baseline emits, for every changed inode,
 *   its absolute NODE (+ DIRENT_ADD for every entry of a directory, EXTENT
 *   for every mapped extent of a file), TOMBSTONE for freed inodes and a
 *   SNAP battery whenever the registry changed; CUT{generation} is emitted
 *   only when the export queue and tombstone ring are empty, i.e. the
 *   records up to the CUT fully describe generation `generation`.
 * - Content bytes are not pinned: EXTENT carries a SHA-256 digest; the
 *   reader fetches bytes with IOC_CHUNK_READ and confirms durability with
 *   IOC_CHUNK_ACK (a digest that is not durable is flagged PENDING).
 *
 * FROZEN (K1): type numbers, header size/field order, body layouts below.
 * Appending a type is a minor change; changing an existing layout needs a
 * new major.
 */
#ifndef DTFS_SRV_EXPORT_H
#define DTFS_SRV_EXPORT_H

#include <linux/types.h>

#define DTFS_KEP_VERSION 1U
#define DTFS_KEP_HDR_BYTES 52U
/* Durable KEP layout identity: the layout epoch the EPOCH body carries.
 * It is the same durable-format generation the BOS layout identity pins
 * (layout/identity-v1 layout_epoch, design §1.7); a change of tree_gran or
 * record framing requires a new value and a new major. */
#define DTFS_KEP_LAYOUT_EPOCH 1ULL
/* Upper bound for one record body; a NODE with many xattrs is split into
 * NODE + NODE_CONT pieces so a single read never exceeds this. */
#define DTFS_KEP_BODY_MAX (256U * 1024U)

struct dtfs_kep_hdr {
	__be16 type;
	__be16 version;
	__be32 flags;
	__be32 payload_len;	/* body bytes following this header */
	__be64 seq;		/* global record sequence */
	__be64 generation;	/* ns_gen at capture */
	__be64 ino;		/* subject inode (0 = none) */
	__be64 aux;		/* type-specific (parent/child/extent index/op) */
	__be32 crc32;		/* crc32 over the body bytes */
	__be32 reserved;	/* must be 0 */
} __packed;

/* dtfs_kep_hdr.flags */
#define DTFS_KEP_F_BASELINE_CONTEXT (1U << 0)	/* record belongs to a baseline */
#define DTFS_KEP_F_PENDING (1U << 1)		/* EXTENT: digest not durable */
#define DTFS_KEP_F_LAST (1U << 2)		/* EXTENT: last extent of the inode */
#define DTFS_KEP_F_SNAP_REGISTRY (1U << 3)	/* SNAP: full-registry battery */

enum dtfs_kep_type {
	DTFS_KEP_EPOCH = 1,
	DTFS_KEP_NODE = 2,
	DTFS_KEP_NODE_CONT = 3,
	DTFS_KEP_DIRENT_ADD = 4,
	DTFS_KEP_DIRENT_DEL = 5,
	DTFS_KEP_EXTENT = 6,
	DTFS_KEP_TOMBSTONE = 7,
	DTFS_KEP_SNAP = 8,
	DTFS_KEP_CUT = 9,
	DTFS_KEP_BASELINE_END = 10,
	DTFS_KEP_ERROR = 11,
};

/* EPOCH (body 24): stream origin.  basis FRESH = a new empty namespace
 * generation (the kernel server is volatile), RESTORED = imported from a
 * published manifest, UNRESTORED = a restarted server that has not been
 * restored (publishing must be refused by the consumer).
 * The kernel export epoch id travels in the header `aux` field of this
 * record (nonzero; inherited across an A13 handover); the body layout
 * stays 24 bytes so v1 consumers parse it unchanged.  `layout_epoch` is
 * DTFS_KEP_LAYOUT_EPOCH, `next_ino` the real allocator cursor. */
enum dtfs_kep_basis {
	DTFS_KEP_BASIS_FRESH = 0,
	DTFS_KEP_BASIS_RESTORED = 1,
	DTFS_KEP_BASIS_UNRESTORED = 2,
};

struct dtfs_kep_epoch {
	__be32 basis;
	__be32 tree_gran;
	__be64 layout_epoch;
	__be64 next_ino;
} __packed;

/* NODE (fixed part 96 + tail): absolute inode state.  The tail is
 * name[name_len] then target[target_len] then n_xattrs x
 * {be16 nlen; be16 vlen; name; value}.  Records whose tail would exceed
 * DTFS_KEP_BODY_MAX are split: the first record carries what fits plus as
 * many complete xattrs as possible, continuation records are NODE_CONT
 * (same ino, aux = part index, body = raw tail continuation bytes already
 * framed by the split points recorded in the first record's counts).  K1
 * emitters never split (fixtures stay far below the bound); consumers must
 * reject a NODE whose counts do not match its tail. */
struct dtfs_kep_node {
	__be32 kind;
	__be32 mode;
	__be32 uid;
	__be32 gid;
	__be32 nlink;
	__be32 rdev;
	__be64 parent;
	__be64 size;
	__be64 trunc_watermark;
	__be64 atime_ns;
	__be64 mtime_ns;
	__be64 ctime_ns;
	__be64 generation;
	__be32 name_len;
	__be32 target_len;
	__be32 n_xattrs;
	__be32 snap_owned;	/* 1 = volatile-snapshot copy (frozen) */
} __packed;

/* DIRENT_ADD (body 32 + name): ino = parent directory, aux = child ino. */
struct dtfs_kep_dirent {
	__be64 child_ino;
	__be64 cookie;		/* stable readdir cookie (0 = none) */
	__be64 dir_generation;	/* parent generation at capture */
	__be32 name_len;
	__be32 reserved;
} __packed;

/* EXTENT (body 48): one mapped extent of a regular file.  ino = file,
 * aux = extent index (offset = index * tree_gran), len = mapped bytes (the
 * stored chunk's length; a short tail chunk leaves the rest of the extent
 * index a hole).  cid is the kernel chunk handle IOC_CHUNK_READ takes; it is
 * valid for the module's lifetime and is NOT a durable object name (the
 * digest is).  digest = SHA-256 of the extent's bytes. */
struct dtfs_kep_extent {
	__be64 cid;
	__be64 len;
	__u8 digest[32];
} __packed;

/* TOMBSTONE (body 8): the inode left the table; drop any local state. */
struct dtfs_kep_tombstone {
	__be64 generation;
} __packed;

/* SNAP (body 40 + name): one volatile-snapshot registry entry.  K1 emits a
 * complete registry battery in one CUT window (DTFS_KEP_F_SNAP_REGISTRY):
 * the battery always opens with one marker record (op = MARK, no name),
 * followed by one CREATE record per live entry.  A consumer replaces its
 * snapshot set with the records between the marker and the next CUT, so an
 * empty registry is an unambiguously empty battery. */
#define DTFS_KEP_SNAP_MARK 0U
#define DTFS_KEP_SNAP_CREATE 1U
#define DTFS_KEP_SNAP_DELETE 2U

struct dtfs_kep_snap {
	__be32 op;
	__be32 uid;
	__be64 root_ino;
	__be64 created_ns;
	__be64 inodes;
	__be32 name_len;
	__be32 reserved;
} __packed;

/* CUT (body 16): every record with seq <= this record's seq describes
 * generation `generation` completely. */
struct dtfs_kep_cut {
	__be64 generation;
	__be64 dirty;		/* 0 in K1 (cut only forms on an empty queue) */
} __packed;

/* BASELINE_END (body 24): the scan that started after EPOCH is complete. */
struct dtfs_kep_baseline_end {
	__be64 generation;
	__be64 next_ino;
	__be64 inodes;
} __packed;

/* ERROR (body 8): recoverable exporter-side error (code = errno). */
struct dtfs_kep_error {
	__be32 code;
	__be32 reserved;
} __packed;

/* ---- exporter entry points (dtfs_srv_export.c; control.c drives them) ---- */

struct dts_export_reader;

bool dts_export_capable(void);
int dts_export_init(void);
void dts_export_exit(void);

struct dts_export_reader *dts_export_reader_open(void);
void dts_export_reader_close(struct dts_export_reader *r);

/* IOC_CHECKPOINT: generation = reader cursor (0 from the next baseline),
 * flags: RESUME forces cursor resume, BASELINE forces a new baseline. */
#define DTFS_SRV_CHECKPOINT_RESUME (1U << 0)
#define DTFS_SRV_CHECKPOINT_BASELINE (1U << 1)
#define DTFS_SRV_CHECKPOINT_WAIT (1U << 2)
int dts_export_checkpoint(struct dts_export_reader *r, u64 generation,
			  u32 flags);

/* One record into buf (capacity cap); *out_len = total bytes written.
 * Returns 1 on a record, 0 when the stream is idle (nothing to say right
 * now), or a negative errno (-ENODATA = cursor expired, baseline needed). */
int dts_export_next(struct dts_export_reader *r, u8 *buf, u32 cap,
		    u32 *out_len);

int dts_export_ack(struct dts_export_reader *r, u64 seq);

/* IOC_CHUNK_READ: stage one content record; reads return the staged records
 * in order.  -EBUSY when the in-flight bound is reached, -ENODATA when the
 * chunk was released (cut invalid), -EBADF on a digest mismatch. */
int dts_export_chunk_read(struct dts_export_reader *r, u64 cid,
			  const u8 *digest, u64 offset, u32 len);
/* Next staged content record: returns 1 with bytes, 0 = nothing staged. */
int dts_export_content_next(struct dts_export_reader *r, u8 *buf, u32 cap,
			    u32 *out_len);

/* IOC_CHUNK_ACK: the control plane persisted (status 0) or permanently
 * failed (<0) one content object.  Durability is per digest and survives
 * until the exporter's bounded set fills (oldest evicted). */
int dts_export_chunk_ack(const u8 *digest, int status);

/* ---- A13 handover continuity ----
 * The kernel export epoch id: nonzero lineage tag stamped into EPOCH.aux.
 * set_epoch() is called by the slot engine with the control plane's
 * activation epoch on cold start/activate; an epoch restored from the H2
 * state stream (dts_export_state_restore) always wins, so a handover
 * successor keeps the exporter's lineage.  When no control plane supplied
 * an id (standalone module), init uses the export_epoch module parameter or
 * a per-load fallback. */
u64 dts_export_epoch(void);
u64 dts_export_seq(void);
void dts_export_set_epoch(u64 epoch);
void dts_export_quiesce_pins(bool suppress);

struct dtfs_srv_export_state_view;

/* Fill the read-only exporter state view (export class STATE). */
void dts_export_state_view(struct dtfs_srv_export_state_view *out);

/* Serialize this exporter's per-module continuation state into the body of
 * one DTFS_SRV_REC_EXPORT_STATE record (dtfs_srv_state.h): epoch, seq
 * retention window, dirty queue, tombstone ring and the bounded
 * durable-digest set.  *out_buf is kvalloc'd.  -EBUSY is never returned here;
 * an attached checkpoint reader degrades the record to
 * flags=BASELINE_REQUIRED with the epoch still carried. */
int dts_export_state_snapshot(void **out_buf, u32 *out_len);

/* Fully validate a received DTFS_SRV_REC_EXPORT_STATE body against this
 * slot's exporter capacities and emptiness (restore may only run on a
 * virgin exporter).  Returns 0 when dts_export_state_restore() cannot fail.
 */
int dts_export_state_check(const void *payload, u32 len);

/* Producer-side validation of a body built by dts_export_state_snapshot()
 * (same checks minus the importer-only capacity/virgin gates).  The state
 * exporter refuses to emit a record that would fail dts_export_state_check.
 */
int dts_export_state_selfcheck(const void *payload, u32 len);

/* Apply a body that passed dts_export_state_check().  Called by the state
 * importer while it holds ns_lock for writing and before the slot is READY,
 * so the successor continues the same stream (same epoch, resumed seq). */
void dts_export_state_restore(const void *payload, u32 len);

#endif /* DTFS_SRV_EXPORT_H */
