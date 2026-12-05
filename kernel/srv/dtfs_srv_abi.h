/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * DTFS server hot-upgrade ops ABI v1: the frozen contract between the
 * resident arbiter module and the replaceable FS slot modules.
 *
 * Design: doc/design/srv-hot-upgrade.md §3.2 and Appendix A/B (QA-001 A13,
 * UC-031 A12).  The arbiter (dtfs_srv_arbiter.ko) owns the control plane,
 * the handover state machine, the blob/resource handle tables and the
 * per-epoch counter blocks; every slot (dtfs_srv.ko, dtfs_srv_b.ko, ...)
 * is a whole FS module that already serves DTF1 and additionally implements
 * the ops table below so the arbiter can park, export, import and activate
 * it in place.
 *
 * FROZEN: every declaration in this file is part of ABI major 1.  Any
 * change to a struct layout, a field's type or order, a function pointer
 * signature, a record type number, a handle class or a command number
 * requires a NEW MAJOR (dtfs_srv_abi_v2.h / dtfs_core_ops_v2 /
 * dtfs_slot_ops_v2); do not edit v1 in place.  A minor bump may only
 * append: new OPTIONAL-flagged record types, new tail members of the ops
 * tables, and new command/attribute numbers.  A successor slot must have
 * minor >= the exporting slot's minor to import its stream.
 *
 * Deliberately NOT frozen here: any FS object layout.  dts_inode,
 * dts_dirent, dts_tree, dts_chunk, dts_snap, dts_mount and friends never
 * appear in this ABI.  State crosses slots as a versioned length-delimited
 * record stream (Appendix A), and OS-owned objects (struct socket, struct
 * file, struct gen_pool, kvmalloc payload) cross only as opaque u64 tokens
 * in the arbiter's handle table.  This header must stay free of FS
 * internals so the two slots can be different builds.
 *
 * Credential discipline: auth_token/auth_token_len in struct
 * dtfs_slot_config point at arbiter-only memory handed to the active slot.
 * They never enter a state record, are never returned to userspace and are
 * never logged (the same rule as the control channel's auth token,
 * dtfs_srv_control.h).
 */
#ifndef DTFS_SRV_ABI_H
#define DTFS_SRV_ABI_H

#include <linux/types.h>
#include <linux/atomic.h>
#include <linux/build_bug.h>
#include <linux/stddef.h>

#include "dtf1_proto.h"

/* ABI version carried by both ops tables and the slot status.  Minor 1
 * (2026-11-18, A13 H3) appends only: the arbiter ops tail below
 * (blob_len/blob_read/slot_register/slot_unregister) and the OPTIONAL
 * HANDOVER_ENV record type.  Every minor-0 declaration above is unchanged.
 * Minor 2 (2026-11-18, A13 H4/H10) appends only: the arbiter ops tail
 * (epoch_block/request_ring) and the request sample ring below; the frozen
 * epoch counter block, every record type and every prior ops entry are
 * unchanged, and a minor-1 slot simply never calls the new entries.
 * Minor 3 (2026-11-19, A13 exporter continuity) appends only: the OPTIONAL
 * EXPORT_STATE record type (the KEP exporter's per-module continuation
 * state: export epoch lineage, seq retention, dirty queue, tombstone ring
 * and the bounded durable-digest set).  A minor <= 2 source emits no such
 * record; a minor <= 2 importer skips it as OPTIONAL. */
#define DTFS_SRV_ABI_MAJOR 1
#define DTFS_SRV_ABI_MINOR 3

/* Exported symbol names: the arbiter exports dtfs_core_ops_v1 (upcall table
 * plus ABI version), each slot exports dtfs_slot_ops_v1 (engine table plus
 * build_id).  Symbol name and DTFS_SRV_ABI_MAJOR move together on a major
 * bump. */
#define DTFS_SRV_ABI_CORE_SYMBOL "dtfs_core_ops_v1"
#define DTFS_SRV_ABI_SLOT_SYMBOL "dtfs_slot_ops_v1"

/* State record stream envelope (design Appendix A). */
#define DTFS_SRV_STATE_MAGIC 0x44545342U /* "DTSB" */
#define DTFS_SRV_STATE_HDR_BYTES 64U	 /* frozen envelope size */
#define DTFS_SRV_STATE_REC_HDR_BYTES 8U	 /* frozen per-record header size */

/* build_id: ASCII build identity (git SHA + srcversion), NUL padded. */
#define DTFS_SRV_ABI_BUILD_ID_BYTES 64U

struct dtfs_slot_config;
struct dtfs_slot_env;
struct dtfs_slot_status;
struct dtfs_arbiter_ops_v1;
struct dtfs_epoch_block;
struct dtfs_req_ring;
struct module;

/* Progress callback shape used by export_state(): stage is one of the
 * DTFS_HANDOVER_* phase numbers, done/total count exported records or
 * bytes.  The arbiter's progress() upcall has the same arguments; the
 * callback form lets the exporting slot report without a table lookup. */
typedef int (*dtfs_slot_progress_cb)(__u32 stage, __u64 done, __u64 total);

/*
 * Slot engine ops (Appendix B.1), exported by the slot module as
 * dtfs_slot_ops_v1.  Every function returns 0 or a negative errno and may
 * sleep (process context only).  probe() must not touch live state;
 * retire() must not close or free any resource whose token was already
 * taken by the successor.
 */
struct dtfs_slot_ops_v1 {
	/* Arbiter upcall table this slot registered against. */
	struct dtfs_arbiter_ops_v1 *core;
	__u32 abi_major;	/* DTFS_SRV_ABI_MAJOR at build time */
	__u32 abi_minor;	/* DTFS_SRV_ABI_MINOR at build time */
	char build_id[DTFS_SRV_ABI_BUILD_ID_BYTES];

	/* Offline self-test: ABI/build_id, record codec vectors, chunk/tree/
	 * snapshot encode-decode checks.  Never touches live sessions. */
	int (*probe)(struct dtfs_slot_config *cfg);
	/* Cold start / first activation: build FS state from the config
	 * snapshot and begin serving under @epoch. */
	int (*start)(struct dtfs_slot_config *cfg, __u64 epoch);
	/* Stop accept and dispatch; park every connection between "previous
	 * request completed" and "next frame byte not yet read".  Must not
	 * shutdown or close any socket.  -ETIMEDOUT past @deadline_ms;
	 * half-frame progress stays in each connection's rx_cursor. */
	int (*park)(__u64 deadline_ms);
	/* Report whether in-flight requests, disk IO and budget waiters have
	 * drained: 0 = drained, -EBUSY = still busy (arbiter re-checks). */
	int (*drain_done)(void);
	/* Serialize all FS state into the arbiter blob @blob as the v1 record
	 * stream, reporting batches through @progress.  No background writer
	 * may touch state once this starts. */
	int (*export_state)(__u64 blob, dtfs_slot_progress_cb progress);
	/* Rebuild state from the record stream in blob @blob; every check in
	 * design §4.4 must pass or the slot rolls back its own objects. */
	int (*import_state)(__u64 blob);
	/* Adopt listener/connection ownership tokens and half-frame cursors
	 * after park and before the gate opens; registers only, must not read
	 * any socket. */
	int (*adopt_env)(struct dtfs_slot_env *env);
	/* Start/resume connection threads with the dispatch gate CLOSED; the
	 * threads wait before reading the next frame. */
	int (*activate)(__u64 epoch);
	/* Open the gate: from here this slot is the only dispatcher and the
	 * handover is irreversible (design §4.6). */
	int (*commit)(__u64 epoch);
	/* Discard everything built by import/adopt (never touches socket
	 * data) and return resource tokens to the arbiter. */
	int (*abort_import)(__u32 reason);
	/* Old slot after abort: re-open accept, unpark connections and
	 * dispatch again under the unchanged claim epoch. */
	int (*resume)(void);
	/* Final teardown after COMMIT: stop all threads/timers, release
	 * state and pins, and drop local pointers to transferred resources
	 * without closing them (detach-only, design §3.5). */
	int (*retire)(__u32 reason);
	/* Fill slot identity, pin counts, epoch and state. */
	int (*status)(struct dtfs_slot_status *out);
};

/*
 * Arbiter upcalls (Appendix B.2), exported by the arbiter as
 * dtfs_core_ops_v1 (upcall table and ABI version).  Hot paths never call
 * into this table; it is only used during prepare/park/export/import and
 * for faults/events.  Handles are opaque u64 indices into arbiter-owned
 * tables; a slot must never dereference or guess one.
 */
struct dtfs_arbiter_ops_v1 {
	__u32 abi_major;	/* DTFS_SRV_ABI_MAJOR of the arbiter */
	__u32 abi_minor;	/* DTFS_SRV_ABI_MINOR of the arbiter */

	/* Allocate a growable blob of up to @max_bytes and return its token
	 * (used for the export stream and the CONFIG/conn-array blobs). */
	int (*blob_alloc)(__u64 max_bytes, __u64 *out_token);
	/* Append @len bytes to blob @token; records stay length-delimited. */
	int (*blob_append)(__u64 token, const void *ptr, __u32 len);
	int (*blob_free)(__u64 token);
	/* Register an OS object (class DTFS_ABI_HANDLE_*) under a token
	 * without transferring ownership; @len is a class-specific length
	 * hint (0 when not applicable). */
	int (*handle_publish)(__u32 class, void *ptr, __u32 len,
			      __u64 *out_token);
	/* Resolve @token to the published pointer for an allowed owner (the
	 * current slot or the declared successor).  Returns NULL on a wrong
	 * class/owner/epoch; @out_len receives the publish-time length. */
	void *(*handle_take)(__u64 token, __u32 class, __u32 *out_len);
	/* Drop a reference obtained by handle_take(); ownership transfer
	 * happens only at COMMIT. */
	int (*handle_put)(__u64 token);
	/* Report export progress to the arbiter watchdog. */
	int (*progress)(__u32 stage, __u64 done, __u64 total);
	/* Report a fatal slot fault; the arbiter aborts the handover. */
	int (*fault)(__u32 reason, int err);
	/* Emit a handover/observability event with a 64-bit value. */
	int (*event)(__u32 code, __u64 value);
	/* Current committed epoch (monotonic, assigned per activation). */
	__u64 (*epoch)(void);

	/*
	 * ---- minor >= 1 appended tail ----
	 * Read access to arbiter blobs and slot registration.  A slot built
	 * against minor 0 never calls these; an arbiter at minor 0 has a
	 * shorter table, so every caller must check abi_minor first.
	 */
	/* Byte length of blob @token (the export stream or a conn array). */
	int (*blob_len)(__u64 token, __u64 *out_len);
	/* Copy %len bytes at offset @off out of blob @token;
	 * -ERANGE when @off + @len exceeds the blob length. */
	int (*blob_read)(__u64 token, __u64 off, void *dst, __u32 len);
	/* Register a loaded slot engine.  @owner is the slot module
	 * (THIS_MODULE): the arbiter holds a module reference while the slot
	 * is registered (rmmod -> EBUSY) and passes a saved copy of the
	 * non-sensitive config to probe()/start().  @name is the module name
	 * (e.g. "dtfs_srv").  Returns an opaque slot id. */
	int (*slot_register)(const char *name, struct module *owner,
			     const struct dtfs_slot_ops_v1 *ops, __u32 flags,
			     __u64 *out_slot);
	/* Drop a registration (slot module exit).  The caller must have been
	 * retired (or never activated); resources still owned by this slot
	 * are released by the arbiter. */
	int (*slot_unregister)(__u64 slot);

	/*
	 * ---- minor >= 2 appended tail ----
	 * Per-epoch accounting (design §6.3).  The arbiter allocates one
	 * frozen dtfs_epoch_block per activation and one request sample ring
	 * per arbiter instance; both live in arbiter memory and outlive any
	 * slot.  The slot fetches its block in start()/activate()/commit()
	 * (the returned pointer is valid until the arbiter seals the epoch at
	 * COMMIT or discards it on abort) and accumulates on it directly: no
	 * per-request upcall exists.  request_ring() returns NULL when the
	 * arbiter was loaded with sampling disabled.
	 */
	/* Counter block for @epoch, allocated on first request.  Returns NULL
	 * when @epoch is 0 or the arbiter's block table is exhausted. */
	struct dtfs_epoch_block *(*epoch_block)(__u64 epoch);
	/* The arbiter's request sample ring (NULL = sampling disabled). */
	struct dtfs_req_ring *(*request_ring)(void);
};

/*
 * Non-sensitive configuration snapshot passed to probe()/start() and
 * carried across a handover as the CONFIG record.  Sensitive material is
 * not part of the stream: auth_token/auth_token_len reference arbiter-only
 * memory that is never exported, never returned to userspace and never
 * logged.  Layout frozen for ABI v1.
 */
struct dtfs_slot_config {
	__u64 tree_gran;	/* extent granularity in bytes */
	__u64 max_bytes;	/* configured memory budget */
	__u64 cap_bytes;	/* enforced budget ceiling */
	__u64 statfs_bytes;	/* advisory total space reported by STATFS */
	__u64 cache_bytes;	/* disk tier total size, 0 = tier disabled */
	__u64 min_free;		/* disk tier free-space floor */
	__u64 index_bytes;	/* disk tier chunk-index budget */
	__u32 max_conns;	/* listener connection cap */
	__u32 pressure_wait_ms;	/* namespace-pressure retry wait */
	__u32 zombie_grace_ms;	/* nlink==0 grace period */
	__u32 io_timeout_ms;	/* disk tier in-flight IO timeout */
	__u32 caps_clear;	/* DTFS_CAP_* bits the operator cleared */
	__u32 flags;		/* reserved (0 in v1); minor additions */
	__u32 auth_token_len;	/* bytes in auth_token, 0 = AUTH disabled */
	/* Arbiter-only credential memory: never exported in state records,
	 * never returned to userspace, never logged. */
	const char *auth_token;
};

/*
 * Transferable environment handed to the successor via adopt_env() after
 * the owner parked and before COMMIT (design §3.2/§4.3).  All tokens are
 * opaque u64 handles in the arbiter's handle/blob tables.
 */
struct dtfs_slot_env {
	__u64 listener_token;	/* struct socket of the listener */
	__u32 conn_count;	/* entries at conn_array_token (<= max_conns) */
	__u32 flags;		/* reserved (0 in v1); minor additions */
	__u64 config_token;	/* blob token: CONFIG record bytes */
	__u64 conn_array_token;	/* blob token: conn_count x conn_env */
	__u64 epoch;		/* epoch the successor serves after COMMIT */
};

/*
 * Frozen per-connection environment value, one array element addressed by
 * dtfs_slot_env.conn_array_token.  The half-frame bytes themselves live in
 * the connection buffer the parking slot keeps; rx_cursor records how far
 * it already read (design §4.2: park-before-recv with an explicit byte
 * cursor).  Layout frozen for ABI v1.
 */
struct dtfs_slot_conn_env {
	__u64 sock_token;	/* arbiter handle: accepted struct socket */
	__u64 meta_token;	/* arbiter blob: mount_id/uid/authed metadata */
	__u64 mount_id;		/* mount this connection belongs to, 0 = none */
	__u32 uid;		/* last authenticated uid */
	__u32 flags;		/* reserved (0 in v1); minor additions */
	/*
	 * rx_cursor: frozen 24-byte half-frame receive cursor.  All fields
	 * are little-endian; the array is zeroed when a connection sits
	 * between frames.
	 *   [ 0.. 3] __u32 phase:       DTFS_ABI_RX_PHASE_*
	 *   [ 4.. 7] __u32 have_header: header bytes consumed (of 56)
	 *   [ 8..11] __u32 payload_len: expected payload bytes (valid when
	 *                               phase == DTFS_ABI_RX_PHASE_PAYLOAD)
	 *   [12..15] __u32 have_payload: payload bytes consumed
	 *   [16..19] __u32 caps_granted: connection's negotiated CAPS bits
	 *                                (0 from older slots -> legacy 1 MiB)
	 *   [20..23] __u32 reserved:     must be zero
	 */
	__u8 rx_cursor[24];
};

/* rx_cursor phase values. */
#define DTFS_ABI_RX_PHASE_IDLE 0U	/* next byte starts a new header */
#define DTFS_ABI_RX_PHASE_HEADER 1U	/* header partially received */
#define DTFS_ABI_RX_PHASE_PAYLOAD 2U	/* header complete, payload partial */

/* Slot lifecycle state reported by status() and the arbiter registry. */
enum dtfs_slot_state {
	DTFS_SLOT_STATE_COLD = 0,	/* loaded, nothing initialized */
	DTFS_SLOT_STATE_PREPARED,	/* probe passed, waiting for handover */
	DTFS_SLOT_STATE_ACTIVE,		/* serving requests, gate open */
	DTFS_SLOT_STATE_PARKED,		/* parked: no dispatch, sockets intact */
	DTFS_SLOT_STATE_READY,		/* imported/adopted/activated, gate closed */
	DTFS_SLOT_STATE_RETIRED,	/* handover done, resources detached */
	DTFS_SLOT_STATE_POISONED,	/* faulted in handover; never call again */
};

/* Slot identity/status snapshot (Appendix B.1 status(out)).  Frozen. */
struct dtfs_slot_status {
	char build_id[DTFS_SRV_ABI_BUILD_ID_BYTES];
	__u32 abi_major;	/* DTFS_SRV_ABI_MAJOR at build time */
	__u32 abi_minor;	/* DTFS_SRV_ABI_MINOR at build time */
	__u64 vermagic_hash;	/* 64-bit digest of the module vermagic */
	__u64 epoch;		/* epoch currently served, 0 = none */
	__u32 mount_pins;	/* live mount module pins held by this slot */
	__u32 conn_pins;	/* live connection module pins held by this slot */
	__u32 state;		/* enum dtfs_slot_state */
	__u32 reserved;		/* must be zero */
};

/*
 * Frozen epoch counter block (Appendix B.3), one instance per activation,
 * allocated and sealed by the arbiter.  The active slot accumulates on it
 * directly with atomic64 operations before/after dispatch; no per-request
 * upcall exists.  Counter semantics:
 *   - requests/errors/bytes_read/bytes_written/opcode[]/errno_class[]
 *     belong to this epoch
 *     only; requests parked during the handover window are counted in
 *     parked_requests/park_wait_ns and never in an epoch's error/latency
 *     statistics (design §6.3);
 *   - max_gap_ns is the largest interval between two request completions
 *     in this epoch (cmpxchg-updated, monotonic approximation);
 *   - first_request_ns/last_complete_ns and first_parked_ns/last_parked_ns
 *     are ktime corners used to derive window lengths.
 */
/* ABI v1 freezes opcode[] at 46 entries (indices 0..45, matching v0.1.5 before
 * DTFS_OPCODE_MAX grew to 46) so newer DTF1 opcodes never shift trailing
 * fields of this arbiter/slot shared-memory struct. */
#define DTFS_ABI_EPOCH_OPCODES 46U

struct dtfs_epoch_block {
	__u64 epoch;
	atomic64_t requests;
	atomic64_t errors;
	atomic64_t bytes_read;
	atomic64_t bytes_written;
	atomic64_t opcode[DTFS_ABI_EPOCH_OPCODES];
	atomic64_t errno_class[8];
	atomic64_t parked_requests;
	atomic64_t park_wait_ns;
	atomic64_t max_request_ns;
	atomic64_t max_gap_ns;
	__u64 first_request_ns;
	__u64 last_complete_ns;
	__u64 first_parked_ns;
	__u64 last_parked_ns;
};

/*
 * Minor-2 request sample ring (design §6.2 DTFS_SRV_EXPORT_REQUESTS, §6.3):
 * a bounded, lock-free evidence ring in arbiter memory that attributes every
 * sampled request to the epoch and slot that actually served it.  The
 * capacity is a power of two chosen by the arbiter (module parameter); the
 * ring is NULL when sampling is disabled.
 *
 * Writer discipline (slot, hot path): idx = atomic64_inc_return(head) - 1;
 * clear seq with WRITE_ONCE, fill the fields, smp_wmb(), then publish
 * WRITE_ONCE(seq, idx + 1).  A reader treats an entry as valid only when
 * seq is non-zero and unchanged across the read; a concurrent overwrite can
 * therefore only drop a sample, never tear a published one.  The ring is
 * evidence, not correctness state: samples may be overwritten by design.
 */
struct dtfs_req_sample {
	__u64 seq;		/* 0 = empty; writer publishes idx + 1 */
	__u64 epoch;		/* committed epoch that served the request */
	__u64 request_id;	/* DTF1 request id */
	__u64 mount_id;
	__u64 dur_ns;		/* request service time */
	__u64 complete_ns;	/* ktime_get_ns() at completion */
	__u32 opcode;
	__s32 result_errno;	/* 0 or the negative errno returned */
};

struct dtfs_req_ring {
	__u32 capacity;		/* power of two */
	__u32 mask;		/* capacity - 1 */
	atomic64_t head;	/* samples written (index = head - 1 mod cap) */
	atomic_t inflight;	/* requests currently being dispatched */
	__u32 reserved;		/* must be zero */
	struct dtfs_req_sample samples[];	/* capacity entries */
};

/*
 * Resource handle classes for handle_publish()/handle_take().  A token of
 * one class is never valid for another.  The objects are kernel-global
 * allocations whose lifetime is independent of the publishing module, so
 * they can outlive the slot that created them (design §3.5, §5).
 */
enum dtfs_abi_handle_class {
	DTFS_ABI_HANDLE_INVALID = 0,
	DTFS_ABI_HANDLE_SOCKET = 1,	/* struct socket * (listener/accepted) */
	DTFS_ABI_HANDLE_FILE = 2,	/* struct file * (chunks.bin) */
	DTFS_ABI_HANDLE_GEN_POOL = 3,	/* struct gen_pool * (disk allocator) */
	DTFS_ABI_HANDLE_MEM = 4,	/* kvmalloc chunk payload */
};

/*
 * State record type numbers, frozen 2026-11-18 (design Appendix A).  The
 * export order in the appendix is frozen too: records may only be appended,
 * never renumbered or reordered.  NS_BASE/NS_DELTA (design §4.4) are not
 * part of v1; a pre-copy extension adds them as new OPTIONAL types.
 */
enum dtfs_srv_state_rec_type {
	DTFS_SRV_REC_SLOT_INFO = 0x0001,
	DTFS_SRV_REC_CONFIG = 0x0002,
	DTFS_SRV_REC_MOUNT = 0x0010,
	DTFS_SRV_REC_TOMBSTONE = 0x0011,
	DTFS_SRV_REC_INODE = 0x0020,
	DTFS_SRV_REC_DIRENT = 0x0021,
	DTFS_SRV_REC_XATTR = 0x0022,
	DTFS_SRV_REC_SYMLINK = 0x0023,
	DTFS_SRV_REC_ZOMBIE = 0x0024,
	DTFS_SRV_REC_HANDLE = 0x0030,
	DTFS_SRV_REC_TREE_ROOT = 0x0040,
	DTFS_SRV_REC_TREE_NODE = 0x0041,
	DTFS_SRV_REC_CHUNK = 0x0050,
	DTFS_SRV_REC_CHUNK_MEM = 0x0051,
	DTFS_SRV_REC_CHUNK_DISK = 0x0052,
	DTFS_SRV_REC_DISK_TIER = 0x0060,
	DTFS_SRV_REC_SNAPSHOT = 0x0070,
	DTFS_SRV_REC_CURSORS = 0x0080,
	DTFS_SRV_REC_STATS = 0x0090,
	/* Minor 1: transferable env (published socket tokens + per-conn
	 * half-frame bytes), emitted only while a handover is in progress,
	 * between STATS and END, and always with the OPTIONAL flag. */
	DTFS_SRV_REC_HANDOVER_ENV = 0x00E1,
	/* Minor 3: KEP exporter continuation state (dtfs_srv_state.h
	 * struct dts_state_exporter), emitted between STATS and END with the
	 * OPTIONAL flag.  Carries the export epoch lineage + seq retention
	 * so a slot switch continues the stream instead of re-baselining. */
	DTFS_SRV_REC_EXPORT_STATE = 0x00E2,
	DTFS_SRV_REC_END = 0x00F0,
};

/* Record header flags (dtfs_state_rec_hdr.flags).  An importing slot may
 * skip an unknown record type only when bit0 is set; otherwise the import
 * is rejected (design §3.2 version policy). */
#define DTFS_SRV_REC_F_OPTIONAL (1U << 0)
#define DTFS_SRV_REC_F_MASK (DTFS_SRV_REC_F_OPTIONAL)

/* Envelope flags (dtfs_state_hdr.flags), design Appendix A. */
#define DTFS_SRV_STATE_F_FULL_BASE (1U << 0)
#define DTFS_SRV_STATE_F_HAS_DELTA (1U << 1)

/*
 * Frozen state stream envelope, exactly 64 bytes, all multi-byte fields
 * little-endian (design Appendix A).  The trailing reserved word pads the
 * appendix field set to the frozen total; it must be zero on export and is
 * not interpreted on import.
 */
struct dtfs_state_hdr {
	__u32 magic;			/* DTFS_SRV_STATE_MAGIC */
	__u16 abi_major;		/* must equal the importer's major */
	__u16 abi_minor;		/* importer minor must be >= this */
	__u32 hdr_bytes;		/* DTFS_SRV_STATE_HDR_BYTES (64) */
	__u32 rec_count;		/* records including END */
	__u64 payload_bytes;		/* total record payload bytes */
	__u64 ns_gen;			/* namespace generation at quiesce */
	__u64 source_epoch;		/* exporting slot's epoch */
	__u64 source_build_id_hash;	/* 64-bit digest of build_id */
	__u32 crc32;			/* record stream CRC32 */
	__u32 flags;			/* DTFS_SRV_STATE_F_* */
	__u64 reserved;			/* must be zero; pads to 64 bytes */
};

/*
 * Frozen 8-byte length-delimited record header; the payload follows and the
 * next record starts on an 8-byte boundary (design Appendix A).  All fields
 * little-endian.
 */
struct dtfs_state_rec_hdr {
	__u16 type;	/* enum dtfs_srv_state_rec_type */
	__u16 flags;	/* DTFS_SRV_REC_F_* */
	__u32 len;	/* payload bytes */
};

/*
 * Minor-1 HANDOVER_ENV record payload (frozen): the exporting slot has
 * published its listener and every live connection through
 * handle_publish(class SOCKET) and appended, right after this struct:
 *   conn_count x struct dtfs_slot_conn_env,
 *   then the raw half-frame bytes of each connection in the same order
 *   (first rx_cursor.have_header bytes of the saved header, then
 *   rx_cursor.have_payload bytes of the saved payload; counts come from
 *   the frozen rx_cursor array).  bytes_len is the total byte count of
 *   that tail region, so an importer can validate the record length
 *   without decoding every connection.
 */
struct dtfs_state_handover_env {
	__u64 listener_token;	/* handle token of the listener socket, 0 = none */
	__u64 served_epoch;	/* epoch the exporting slot served */
	__u32 conn_count;	/* dtfs_slot_conn_env entries that follow */
	__u32 flags;		/* reserved (0 in v1.1) */
	__u32 bytes_len;	/* total half-frame bytes after the conn array */
	__u32 reserved;		/* must be zero */
	/* conn_count x struct dtfs_slot_conn_env; then bytes_len bytes */
} __packed;

/* conn_env.flags bits (dtfs_slot_conn_env.flags, minor >= 1). */
#define DTFS_ABI_CONN_F_AUTHED (1U << 0)	/* connection passed AUTH */

/* Parse a HANDOVER_ENV record payload (not including the record header).
 * Returns 0 and fills @out_listener/@out_count/@out_served_epoch when the
 * payload is well-formed, -EINVAL otherwise. */
static inline int dtfs_state_handover_env_check(const void *payload, __u32 len,
						__u64 *out_listener,
						__u32 *out_count,
						__u64 *out_served_epoch)
{
	const struct dtfs_state_handover_env *e = payload;
	__u64 tail;

	if (len < sizeof(*e))
		return -EINVAL;
	if (e->reserved || e->flags)
		return -EINVAL;
	if (e->conn_count > 65536)
		return -EINVAL;
	tail = (__u64)e->conn_count * sizeof(struct dtfs_slot_conn_env) +
	       e->bytes_len;
	if ((__u64)len != sizeof(*e) + tail)
		return -EINVAL;
	*out_listener = e->listener_token;
	*out_count = e->conn_count;
	*out_served_epoch = e->served_epoch;
	return 0;
}

/*
 * Generic-netlink command numbers of the handover control plane (design
 * §6.1).  They are appended after the existing commands 1..6 of
 * enum dtfs_srv_genl_cmd (dtfs_srv_control.h); existing numbers are never
 * renumbered, so the family version stays 1.  All require CAP_NET_ADMIN.
 */
#define DTFS_UPGRADE_CMD_SLOT_INFO 7	/* slot registry/epoch/pins/phase */
#define DTFS_UPGRADE_CMD_PREPARE 8	/* probe a candidate slot */
#define DTFS_UPGRADE_CMD_SWITCH 9	/* async park/drain/export/import/ready */
#define DTFS_UPGRADE_CMD_COMMIT 10	/* open the gate, retire the old slot */
#define DTFS_UPGRADE_CMD_ABORT 11	/* abort before COMMIT, resume old slot */
#define DTFS_UPGRADE_CMD_STATUS 12	/* per-phase handover status */

/* Handover state machine phases (design §4.1); reported by SLOT_INFO and
 * UPGRADE_STATUS. */
enum dtfs_handover_phase {
	DTFS_HANDOVER_IDLE = 0,
	DTFS_HANDOVER_PREPARED,
	DTFS_HANDOVER_PARKING,
	DTFS_HANDOVER_DRAINED,
	DTFS_HANDOVER_EXPORTED,
	DTFS_HANDOVER_IMPORTED,
	DTFS_HANDOVER_READY,
	DTFS_HANDOVER_COMMITTED,
	DTFS_HANDOVER_ABORTED,
};

/*
 * Compile-time proof of the frozen v1 layout.  Called once from the control
 * module init so the checks are evaluated in every build; the function has
 * no runtime effect.
 */
static inline void dtfs_srv_abi_build_asserts(void)
{
	BUILD_BUG_ON(DTFS_SRV_ABI_MAJOR != 1);
	BUILD_BUG_ON(DTFS_SRV_STATE_MAGIC != 0x44545342U);

	/* Appendix A: envelope is 64 bytes, record header is 8 bytes. */
	BUILD_BUG_ON(sizeof(struct dtfs_state_hdr) != DTFS_SRV_STATE_HDR_BYTES);
	BUILD_BUG_ON(sizeof(struct dtfs_state_rec_hdr) !=
		     DTFS_SRV_STATE_REC_HDR_BYTES);
	BUILD_BUG_ON(DTFS_SRV_STATE_HDR_BYTES != 64U);
	BUILD_BUG_ON(DTFS_SRV_STATE_REC_HDR_BYTES != 8U);
	BUILD_BUG_ON(offsetof(struct dtfs_state_hdr, crc32) != 48);
	BUILD_BUG_ON(offsetof(struct dtfs_state_hdr, flags) != 52);
	BUILD_BUG_ON(offsetof(struct dtfs_state_hdr, reserved) != 56);

	/* Record numbers are frozen and fit the 16-bit v1 type space. */
	BUILD_BUG_ON(DTFS_SRV_REC_SLOT_INFO != 0x0001);
	BUILD_BUG_ON(DTFS_SRV_REC_CONFIG != 0x0002);
	BUILD_BUG_ON(DTFS_SRV_REC_MOUNT != 0x0010);
	BUILD_BUG_ON(DTFS_SRV_REC_TOMBSTONE != 0x0011);
	BUILD_BUG_ON(DTFS_SRV_REC_INODE != 0x0020);
	BUILD_BUG_ON(DTFS_SRV_REC_DIRENT != 0x0021);
	BUILD_BUG_ON(DTFS_SRV_REC_XATTR != 0x0022);
	BUILD_BUG_ON(DTFS_SRV_REC_SYMLINK != 0x0023);
	BUILD_BUG_ON(DTFS_SRV_REC_ZOMBIE != 0x0024);
	BUILD_BUG_ON(DTFS_SRV_REC_HANDLE != 0x0030);
	BUILD_BUG_ON(DTFS_SRV_REC_TREE_ROOT != 0x0040);
	BUILD_BUG_ON(DTFS_SRV_REC_TREE_NODE != 0x0041);
	BUILD_BUG_ON(DTFS_SRV_REC_CHUNK != 0x0050);
	BUILD_BUG_ON(DTFS_SRV_REC_CHUNK_MEM != 0x0051);
	BUILD_BUG_ON(DTFS_SRV_REC_CHUNK_DISK != 0x0052);
	BUILD_BUG_ON(DTFS_SRV_REC_DISK_TIER != 0x0060);
	BUILD_BUG_ON(DTFS_SRV_REC_SNAPSHOT != 0x0070);
	BUILD_BUG_ON(DTFS_SRV_REC_CURSORS != 0x0080);
	BUILD_BUG_ON(DTFS_SRV_REC_STATS != 0x0090);
	BUILD_BUG_ON(DTFS_SRV_REC_HANDOVER_ENV != 0x00E1);
	BUILD_BUG_ON(DTFS_SRV_REC_EXPORT_STATE != 0x00E2);
	BUILD_BUG_ON(DTFS_SRV_REC_END != 0x00F0);
	BUILD_BUG_ON(DTFS_SRV_REC_END > 0x00FF);

	/* Handle classes are frozen and stay inside one nibble. */
	BUILD_BUG_ON(DTFS_ABI_HANDLE_SOCKET != 1);
	BUILD_BUG_ON(DTFS_ABI_HANDLE_FILE != 2);
	BUILD_BUG_ON(DTFS_ABI_HANDLE_GEN_POOL != 3);
	BUILD_BUG_ON(DTFS_ABI_HANDLE_MEM != 4);
	BUILD_BUG_ON(DTFS_ABI_HANDLE_MEM > 15);

	/* dtfs_slot_ops_v1 leads with the core pointer + ABI identity so the
	 * arbiter can validate a table before calling any other entry. */
	BUILD_BUG_ON(offsetof(struct dtfs_slot_ops_v1, core) != 0);
	BUILD_BUG_ON(offsetof(struct dtfs_slot_ops_v1, abi_major) !=
		     sizeof(void *));
	BUILD_BUG_ON(offsetof(struct dtfs_slot_ops_v1, abi_minor) !=
		     sizeof(void *) + 4);
	BUILD_BUG_ON(offsetof(struct dtfs_slot_ops_v1, build_id) !=
		     sizeof(void *) + 8);

	/* Frozen epoch counter block (ABI v1): opcode[] stays pinned at 46
	 * entries so arbiter and slot builds from different releases agree on
	 * every field offset. */
	BUILD_BUG_ON(DTFS_ABI_EPOCH_OPCODES != 46U);
	BUILD_BUG_ON(sizeof(struct dtfs_epoch_block) != 536);
	BUILD_BUG_ON(offsetof(struct dtfs_epoch_block, opcode) != 40);
	BUILD_BUG_ON(offsetof(struct dtfs_epoch_block, errno_class) != 408);
	BUILD_BUG_ON(offsetof(struct dtfs_epoch_block, parked_requests) != 472);
	BUILD_BUG_ON(offsetof(struct dtfs_epoch_block, first_request_ns) != 504);
	BUILD_BUG_ON(offsetof(struct dtfs_epoch_block, last_parked_ns) != 528);

	/* Minor-2 request ring: both modules address the header and the
	 * sample fields by fixed offset (the ring is shared memory, not a
	 * record stream), so pin them here. */
	BUILD_BUG_ON(offsetof(struct dtfs_req_ring, head) != 8);
	BUILD_BUG_ON(offsetof(struct dtfs_req_ring, inflight) != 16);
	BUILD_BUG_ON(offsetof(struct dtfs_req_ring, samples) != 24);
	BUILD_BUG_ON(sizeof(struct dtfs_req_sample) != 56);
	BUILD_BUG_ON(offsetof(struct dtfs_req_sample, epoch) != 8);
	BUILD_BUG_ON(offsetof(struct dtfs_req_sample, complete_ns) != 40);
	BUILD_BUG_ON(offsetof(struct dtfs_req_sample, opcode) != 48);
	BUILD_BUG_ON(offsetof(struct dtfs_req_sample, result_errno) != 52);
}

#endif /* DTFS_SRV_ABI_H */
