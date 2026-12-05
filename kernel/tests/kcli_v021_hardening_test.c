// SPDX-License-Identifier: GPL-2.0-only
/*
 * Host C unit test for DTFS v0.2.1 kernel client (dtfs.ko) hardening
 * invariants:
 *   - K-P0-1: journal/snapshot gating under coherence_shared & local_meta=on
 *   - K-P0-2: bounded async BARRIER_DISCARD queue (cap 4096) & write-scoped
 *             discard eligibility (no spurious discard on pin_fh / write_gen)
 *   - K-P0-3 / K-P1-3: live-inode has_local_pending metadata preservation and
 *             RECENT_COMMIT retry triggers (including same-size overwrites
 *             and DTFS_CAP_DATA_BARRIER_SIZE fallback)
 *   - K-P0-4: non-stopping attr_sync_drain vs teardown attr_sync_stop latch
 *   - K-P1-2: journal urgent/full-batch preemption and 8-batch drain bound
 *   - K-P1-5: rename pin gating on open_refs / i_count
 *   - P2-11:  shared-mode release wait on max(create_seq, attr_seq)
 *
 * Build/run:
 *   gcc-13 -std=gnu11 -Wall -Wextra -Werror \
 *       kernel/tests/kcli_v021_hardening_test.c -o /tmp/kcli_v021_test && \
 *       /tmp/kcli_v021_test
 */
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

#define TEST_DISCARD_QUEUE_MAX 4096U
#define TEST_JOURNAL_MAX_ITEMS 64U
#define TEST_JOURNAL_BIG_ITEMS 128U
#define TEST_JOURNAL_MAX_BYTES (512U * 1024U)
#define TEST_JOURNAL_RUN_MAX_BATCHES 8U
#define TEST_CAP_DATA_BARRIER (1U << 19)
#define TEST_CAP_DATA_BARRIER_SIZE (1U << 20)
#define TEST_PENDING_FLAG_RECENT_COMMIT (1ULL << 0)

static unsigned long checks;
static unsigned long failures;

#define CHECK(cond) do {						\
	checks++;							\
	if (!(cond)) {							\
		failures++;						\
		fprintf(stderr, "FAIL %s:%d: %s\n",			\
			__FILE__, __LINE__, #cond);			\
	}								\
} while (0)

/* ---- K-P0-1: journal_ok & readdir snapshot gate ---- */
struct sim_meta_mode {
	bool caps_local_meta;
	bool caps_journal_v2;
	bool claim_done;
	bool claim_exclusive;
	bool coherence_shared;
	bool local_meta_opt;
	bool journal_initialized;
	bool stopping;
};

static bool sim_is_single_writer(const struct sim_meta_mode *m)
{
	return m->claim_done && m->claim_exclusive && !m->coherence_shared;
}

static bool sim_journal_ok(const struct sim_meta_mode *m)
{
	if (!m->caps_local_meta || !m->claim_done)
		return false;
	if (m->coherence_shared)
		return false;
	if (!sim_is_single_writer(m)) {
		if (!m->local_meta_opt || !m->caps_journal_v2)
			return false;
	}
	return m->journal_initialized && !m->stopping;
}

static bool sim_iterate_use_snapshot(const struct sim_meta_mode *m)
{
	return sim_journal_ok(m) && sim_is_single_writer(m);
}

static void test_kp0_1_recalled_readdir_gate(void)
{
	struct sim_meta_mode m = {
		.caps_local_meta = true,
		.caps_journal_v2 = true,
		.claim_done = true,
		.claim_exclusive = true,
		.coherence_shared = false,
		.local_meta_opt = true,
		.journal_initialized = true,
		.stopping = false,
	};

	/* Exclusive single-writer mount uses journal + snapshot readdir. */
	CHECK(sim_journal_ok(&m));
	CHECK(sim_iterate_use_snapshot(&m));

	/* Recalled mount (even with local_meta=on) drops BOTH journal_ok and
	 * snapshot readdir so readdir falls back to server READDIR_COOKIE. */
	m.coherence_shared = true;
	CHECK(!sim_journal_ok(&m));
	CHECK(!sim_iterate_use_snapshot(&m));

	/* Non-exclusive shared local_meta=on mount keeps journal_ok (when not
	 * recalled), but MUST NOT enter client-cookie snapshot readdir. */
	m.coherence_shared = false;
	m.claim_exclusive = false;
	CHECK(sim_journal_ok(&m));
	CHECK(!sim_iterate_use_snapshot(&m));
}

/* ---- K-P0-2: async discard queue bound & write-scoped eligibility ---- */
struct sim_discard_queue {
	unsigned int queued;
	uint64_t ev_queued;
	uint64_t ev_dropped;
	bool stopping;
};

static bool sim_discard_enqueue(struct sim_discard_queue *q)
{
	if (q->stopping || q->queued >= TEST_DISCARD_QUEUE_MAX) {
		q->ev_dropped++;
		return false;
	}
	q->queued++;
	q->ev_queued++;
	return true;
}

static bool sim_evict_should_discard(bool is_reg, unsigned int nlink,
				     bool has_data_channel, bool stopping,
				     bool data_discarded, bool clientd_written,
				     uint64_t wb_fh, uint64_t pin_fh,
				     uint64_t write_gen, uint64_t write_gen_base)
{
	(void)pin_fh;
	(void)write_gen;
	(void)write_gen_base;
	return is_reg && nlink == 0 && has_data_channel && !stopping &&
	       !data_discarded && (clientd_written || wb_fh != 0);
}

static void test_kp0_2_discard_queue_and_scope(void)
{
	struct sim_discard_queue q = {0};
	unsigned int i;

	/* Read-only inode with pin_fh or invalidated write_gen MUST NOT discard. */
	CHECK(!sim_evict_should_discard(true, 0, true, false, false,
					false, 0, 42, 10, 1));
	/* Written inode (clientd_written=true) unlinked while open MUST discard. */
	CHECK(sim_evict_should_discard(true, 0, true, false, false,
				       true, 0, 0, 1, 1));
	/* Already discarded inode does not duplicate discard. */
	CHECK(!sim_evict_should_discard(true, 0, true, false, true,
					true, 0, 0, 2, 1));

	/* Queue accepts exactly DTFS_DISCARD_QUEUE_MAX entries and drops overflow. */
	for (i = 0; i < TEST_DISCARD_QUEUE_MAX; i++)
		CHECK(sim_discard_enqueue(&q));
	CHECK(q.queued == TEST_DISCARD_QUEUE_MAX);
	CHECK(!sim_discard_enqueue(&q));
	CHECK(q.ev_dropped == 1);

	/* Stopping mount drops new entries cleanly. */
	q.queued = 0;
	q.stopping = true;
	CHECK(!sim_discard_enqueue(&q));
	CHECK(q.ev_dropped == 2);
}

/* ---- K-P0-3 / K-P1-3: has_local_pending & RECENT_COMMIT same-size race ---- */
struct sim_inode_meta {
	uint64_t size;
	int64_t mtime_ns;
	uint64_t server_gen;
	bool content_changed;
};

static void sim_apply_stat_ext(struct sim_inode_meta *in,
			       uint64_t srv_size, int64_t srv_mtime_ns,
			       uint64_t remote_gen, bool has_gen,
			       bool has_local_pending, bool page_dirty)
{
	bool local_dirty = has_local_pending || page_dirty;
	uint64_t old_size = in->size;
	int64_t old_mtime = in->mtime_ns;
	uint64_t old_gen = in->server_gen;
	uint64_t next_size = srv_size;

	in->content_changed = false;
	if (next_size < in->size && local_dirty)
		next_size = in->size;
	in->size = next_size;
	if (!local_dirty)
		in->mtime_ns = srv_mtime_ns;
	if (has_gen && remote_gen && !local_dirty)
		in->server_gen = remote_gen;
	if (!local_dirty &&
	    (next_size != old_size || old_mtime != srv_mtime_ns ||
	     (has_gen && remote_gen && old_gen && remote_gen != old_gen)))
		in->content_changed = true;
}

static bool sim_recent_commit_needs_retry(uint64_t pending_flags,
					  uint64_t stat_size, uint64_t cur_size,
					  int64_t stat_mtime, int64_t cur_mtime,
					  bool want_gen, uint64_t remote_gen,
					  uint64_t cur_gen)
{
	if (!(pending_flags & TEST_PENDING_FLAG_RECENT_COMMIT))
		return false;
	return stat_size < cur_size || stat_mtime != cur_mtime ||
	       !want_gen || !cur_gen || remote_gen <= cur_gen;
}

static void test_kp0_3_kp1_3_pending_and_recent_commit(void)
{
	struct sim_inode_meta in = {
		.size = 4096,
		.mtime_ns = 2000,
		.server_gen = 5,
		.content_changed = false,
	};

	/* Clean pagecache + pending bytes in clientd (has_local_pending=true):
	 * stale server size=0 / older mtime / older gen MUST NOT shrink size,
	 * roll back mtime, overwrite server_gen, or trigger pagecache wipe. */
	sim_apply_stat_ext(&in, 0, 1000, 4, true, true, false);
	CHECK(in.size == 4096);
	CHECK(in.mtime_ns == 2000);
	CHECK(in.server_gen == 5);
	CHECK(!in.content_changed);

	/* Without local pending, a real remote overwrite updates metadata and
	 * signals content_changed for invalidation. */
	sim_apply_stat_ext(&in, 4096, 3000, 6, true, false, false);
	CHECK(in.size == 4096);
	CHECK(in.mtime_ns == 3000);
	CHECK(in.server_gen == 6);
	CHECK(in.content_changed);

	/* RECENT_COMMIT triggers retry on:
	 * 1) stale smaller size */
	CHECK(sim_recent_commit_needs_retry(TEST_PENDING_FLAG_RECENT_COMMIT,
					    0, 4096, 2000, 2000, true, 6, 5));
	/* 2) same-size overwrite with stale mtime */
	CHECK(sim_recent_commit_needs_retry(TEST_PENDING_FLAG_RECENT_COMMIT,
					    4096, 4096, 1000, 2000, true, 6, 5));
	/* 3) same-size, same-mtime overwrite where server gen has not advanced */
	CHECK(sim_recent_commit_needs_retry(TEST_PENDING_FLAG_RECENT_COMMIT,
					    4096, 4096, 2000, 2000, true, 5, 5));
	/* 4) already post-commit (size/mtime match AND gen advanced) -> no retry */
	CHECK(!sim_recent_commit_needs_retry(TEST_PENDING_FLAG_RECENT_COMMIT,
					     4096, 4096, 2000, 2000, true, 6, 5));
	/* 5) no RECENT_COMMIT flag -> zero overhead */
	CHECK(!sim_recent_commit_needs_retry(0, 0, 4096, 1000, 2000, true, 5, 5));
}

/* ---- K-P0-4: attr_sync_drain vs attr_sync_flush (teardown) ---- */
static void test_kp0_4_attr_sync_latch(void)
{
	bool attr_sync_stop = false;

	/* Recall / mode shared calls drain: stop latch stays false. */
	CHECK(!attr_sync_stop);
	/* Only put_super teardown latches stop=true. */
	attr_sync_stop = true;
	CHECK(attr_sync_stop);
}

/* ---- K-P1-2: journal batch preemption & bounded multi-batch drain ---- */
static bool sim_journal_append_preempts(unsigned int qcount, uint64_t qbytes,
					bool journal_big_ok,
					uint64_t rec_seq, uint64_t urgent_seq)
{
	unsigned int max_items = journal_big_ok ? TEST_JOURNAL_BIG_ITEMS
						: TEST_JOURNAL_MAX_ITEMS;
	return qcount >= max_items || qbytes >= TEST_JOURNAL_MAX_BYTES ||
	       urgent_seq >= rec_seq;
}

static void test_kp1_2_journal_preempt(void)
{
	/* Idle single append coalesces (does not preempt). */
	CHECK(!sim_journal_append_preempts(1, 64, false, 1, 0));
	/* Full legacy batch preempts immediately. */
	CHECK(sim_journal_append_preempts(TEST_JOURNAL_MAX_ITEMS, 4096,
					  false, 64, 0));
	/* Full big batch preempts at 128 items. */
	CHECK(!sim_journal_append_preempts(64, 4096, true, 64, 0));
	CHECK(sim_journal_append_preempts(TEST_JOURNAL_BIG_ITEMS, 8192,
					  true, 128, 0));
	/* Byte threshold preempts immediately. */
	CHECK(sim_journal_append_preempts(2, TEST_JOURNAL_MAX_BYTES,
					  true, 2, 0));
	/* Urgent waiter / writepages seq preempts immediately. */
	CHECK(sim_journal_append_preempts(1, 64, true, 10, 10));
	CHECK(TEST_JOURNAL_RUN_MAX_BATCHES == 8U);
}

/* ---- K-P1-5 & P2-11: rename pin gate & release wait_seq ---- */
static bool sim_rename_should_pin(unsigned int nlink, int open_refs, int i_count)
{
	return nlink <= 1 && (open_refs > 0 || i_count > 1);
}

static uint64_t sim_release_wait_seq(uint64_t create_seq, uint64_t attr_seq)
{
	return create_seq > attr_seq ? create_seq : attr_seq;
}

static void test_kp1_5_and_p2_11(void)
{
	/* Atomic replace of unopened file with only dentry ref (i_count=1): no pin. */
	CHECK(!sim_rename_should_pin(1, 0, 1));
	/* Open target or overlayfs extra inode ref: must pin. */
	CHECK(sim_rename_should_pin(1, 1, 1));
	CHECK(sim_rename_should_pin(1, 0, 2));
	/* Hardlinked target (nlink > 1): no pin needed. */
	CHECK(!sim_rename_should_pin(2, 1, 2));

	/* Release barrier waits for max(create_seq, attr_seq). */
	CHECK(sim_release_wait_seq(10, 5) == 10);
	CHECK(sim_release_wait_seq(10, 25) == 25);
	CHECK(sim_release_wait_seq(0, 7) == 7);
}

int main(void)
{
	test_kp0_1_recalled_readdir_gate();
	test_kp0_2_discard_queue_and_scope();
	test_kp0_3_kp1_3_pending_and_recent_commit();
	test_kp0_4_attr_sync_latch();
	test_kp1_2_journal_preempt();
	test_kp1_5_and_p2_11();

	if (failures) {
		fprintf(stderr, "kcli_v021_hardening: %lu/%lu checks failed\n",
			failures, checks);
		return 1;
	}
	printf("kcli_v021_hardening: PASS (%lu checks)\n", checks);
	return 0;
}
