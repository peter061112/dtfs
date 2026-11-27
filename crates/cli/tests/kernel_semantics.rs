//! Host-side unit tests for the kernel client state machines (T6/T8).
//!
//! The 5.15 module itself cannot be unit-tested on a build host, so
//! `crates/cli/src/kernel.rs` carries pure reference models of the exact
//! logic in `kernel/dtfs.c` (claim client/registry, GCRA pacing, writeback
//! batching, dirty-age policy). These tests pin the semantics the C code
//! implements; mount-level validation remains a node-level acceptance step.
#[allow(dead_code)] // production-only helpers (mount/unmount) are unused here
#[path = "../src/kernel.rs"]
mod kernel;

use kernel::semantics::*;
use kernel::{
    MountOptions, DEFAULT_SOCK_BUF_BYTES, KERNEL_FIXED_RESERVE_BYTES, MIN_PAGE_BUDGET_BYTES,
};
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

const PAGE: u64 = 4096;
const NS_PER_SEC: u64 = 1_000_000_000;

fn reply(epoch: u64, lease_secs: u32, granted_flags: u32) -> [u8; 16] {
    let mut bytes = [0u8; 16];
    bytes[0..8].copy_from_slice(&epoch.to_be_bytes());
    bytes[8..12].copy_from_slice(&lease_secs.to_be_bytes());
    bytes[12..16].copy_from_slice(&granted_flags.to_be_bytes());
    bytes
}

// ---- DTFS_CLAIM wire ------------------------------------------------------

#[test]
fn claim_reply_is_big_endian_and_exactly_16_bytes() {
    let parsed = parse_claim_reply(&reply(7, 120, CLAIM_GRANTED_EXCLUSIVE)).unwrap();
    assert_eq!(
        parsed,
        ClaimReply {
            epoch: 7,
            lease_secs: 120,
            granted_flags: CLAIM_GRANTED_EXCLUSIVE
        }
    );
    for length in [0usize, 8, 12, 15, 17, 24] {
        assert_eq!(
            parse_claim_reply(&vec![0u8; length]).unwrap_err().code,
            libc::EPROTO,
            "length {length}"
        );
    }
    assert_eq!(parse_claim_reply(&reply(0, 120, 0)).unwrap_err().code, libc::EPROTO);
    assert_eq!(parse_claim_reply(&reply(1, 0, 0)).unwrap_err().code, libc::EPROTO);
    assert_eq!(parse_claim_reply(&reply(1, 86_401, 0)).unwrap_err().code, libc::EPROTO);
}

#[test]
fn claim_client_handles_enosys_busy_eacces_and_epochs() {
    // Old server: a shared mount continues, an exclusive mount refuses.
    let mut shared = ClaimClient::new(false);
    assert_eq!(
        shared.observe(libc::ENOSYS, &[]).unwrap(),
        ClaimOutcome::SharedUnsupported
    );
    assert!(shared.unsupported());
    assert_eq!(shared.claim_flags(), 0);
    // The current registry only implements exclusive claims: EINVAL is the
    // same "shared claim not supported" answer for a shared mount.
    let mut shared = ClaimClient::new(false);
    assert_eq!(
        shared.observe(libc::EINVAL, &[]).unwrap(),
        ClaimOutcome::SharedUnsupported
    );
    assert!(shared.unsupported());
    // EINVAL for an exclusive claim stays a hard error.
    assert_eq!(
        ClaimClient::new(true).observe(libc::EINVAL, &[]).unwrap(),
        ClaimOutcome::Denied {
            errno: libc::EINVAL,
            holder: None
        }
    );
    let mut exclusive = ClaimClient::new(true);
    assert_eq!(exclusive.claim_flags(), CLAIM_EXCLUSIVE);
    assert_eq!(
        exclusive.observe(libc::ENOSYS, &[]).unwrap(),
        ClaimOutcome::Denied {
            errno: libc::EOPNOTSUPP,
            holder: None
        }
    );

    // EBUSY carries optional non-sensitive holder context.
    let mut client = ClaimClient::new(true);
    assert_eq!(
        client.observe(libc::EBUSY, &reply(3, 87, 1)).unwrap(),
        ClaimOutcome::Denied {
            errno: libc::EBUSY,
            holder: Some(ClaimReply {
                epoch: 3,
                lease_secs: 87,
                granted_flags: 1
            })
        }
    );
    assert_eq!(
        client.observe(libc::EBUSY, &[]).unwrap(),
        ClaimOutcome::Denied {
            errno: libc::EBUSY,
            holder: None
        }
    );
    assert_eq!(client.epoch(), None);

    // Grant, idempotent re-claim on reconnect, regrant after server restart.
    assert_eq!(
        client.observe(0, &reply(4, 120, 1)).unwrap(),
        ClaimOutcome::Granted(ClaimReply {
            epoch: 4,
            lease_secs: 120,
            granted_flags: 1
        })
    );
    assert_eq!(client.epoch(), Some(4));
    assert_eq!(
        client.observe(0, &reply(4, 119, 1)).unwrap(),
        ClaimOutcome::Idempotent(ClaimReply {
            epoch: 4,
            lease_secs: 119,
            granted_flags: 1
        })
    );
    assert_eq!(
        client.observe(0, &reply(5, 120, 1)).unwrap(),
        ClaimOutcome::Regranted(ClaimReply {
            epoch: 5,
            lease_secs: 120,
            granted_flags: 1
        })
    );
    assert_eq!(client.epoch(), Some(5));

    // An exclusive request never accepts a shared-only grant.
    let mut downgraded = ClaimClient::new(true);
    assert_eq!(
        downgraded.observe(0, &reply(9, 120, 0)).unwrap(),
        ClaimOutcome::Denied {
            errno: libc::EACCES,
            holder: None
        }
    );
    assert_eq!(downgraded.epoch(), None);

    // Other errors pass through unchanged (mount fails, no auto re-claim).
    for errno in [libc::EACCES, libc::ESTALE, libc::EINVAL] {
        assert_eq!(
            ClaimClient::new(true).observe(errno, &[]).unwrap(),
            ClaimOutcome::Denied {
                errno,
                holder: None
            }
        );
    }
}

// ---- claim registry (server-side reference model) -------------------------

fn tree() -> ClaimTree {
    // 1 -> 50 -> 100 -> 101, 1 -> 200
    let mut tree = ClaimTree::new();
    tree.link(1, 50);
    tree.link(50, 100);
    tree.link(100, 101);
    tree.link(1, 200);
    tree
}

#[test]
fn claim_intersection_covers_equal_ancestors_and_descendants() {
    let tree = tree();
    assert!(tree.intersects(100, 100));
    assert!(tree.intersects(100, 101));
    assert!(tree.intersects(101, 100));
    assert!(tree.intersects(50, 101));
    assert!(tree.intersects(101, 50));
    assert!(tree.intersects(1, 200));
    assert!(!tree.intersects(200, 100));
    assert!(tree.intersects(101, 1)); // 1 is an ancestor of 101
    assert!(!tree.intersects(50, 200));
}

#[test]
fn claim_intersection_survives_a_parent_cycle() {
    let mut tree = ClaimTree::new();
    tree.link(2, 3);
    tree.link(3, 2);
    assert!(tree.intersects(2, 3));
    assert!(!tree.intersects(2, 4));
}

#[test]
fn exclusive_claims_reject_the_whole_subtree_and_shared_neighbours() {
    let tree = tree();
    let mut registry = ClaimRegistry::new(120);
    assert_eq!(
        registry.claim(&tree, 1000, 11, 100, true, 0),
        ClaimDecision::Granted {
            epoch: 1,
            lease_secs: 120,
            granted_flags: CLAIM_GRANTED_EXCLUSIVE
        }
    );
    // Same root, descendant, and ancestor are all blocked; epoch is reported.
    for root in [100u64, 101, 50, 1] {
        assert_eq!(
            registry.claim(&tree, 2000, 21, root, true, NS_PER_SEC),
            ClaimDecision::Busy {
                holder_epoch: 1,
                holder_lease_secs: 119
            },
            "root {root}"
        );
    }
    // An unrelated root is grantable with a strictly larger epoch.
    assert_eq!(
        registry.claim(&tree, 2000, 22, 200, true, NS_PER_SEC),
        ClaimDecision::Granted {
            epoch: 2,
            lease_secs: 120,
            granted_flags: CLAIM_GRANTED_EXCLUSIVE
        }
    );
    assert_eq!(registry.claim_count(), 2);
}

#[test]
fn shared_claims_coexist_unless_an_exclusive_claim_intersects() {
    let tree = tree();
    let mut registry = ClaimRegistry::new(120);
    assert!(matches!(
        registry.claim(&tree, 1, 31, 100, false, 0),
        ClaimDecision::Granted { granted_flags: 0, .. }
    ));
    assert!(matches!(
        registry.claim(&tree, 2, 32, 100, false, 0),
        ClaimDecision::Granted { .. }
    ));
    assert!(matches!(
        registry.claim(&tree, 2, 33, 101, false, 0),
        ClaimDecision::Granted { .. }
    ));
    // Shared claims block an exclusive request anywhere in the subtree.
    assert!(matches!(
        registry.claim(&tree, 3, 34, 100, true, 0),
        ClaimDecision::Busy { holder_epoch: 1, .. }
    ));
    // ...and a shared request is refused once an exclusive claim exists.
    let mut registry = ClaimRegistry::new(120);
    assert!(matches!(
        registry.claim(&tree, 1, 31, 100, true, 0),
        ClaimDecision::Granted { .. }
    ));
    assert!(matches!(
        registry.claim(&tree, 2, 32, 101, false, 0),
        ClaimDecision::Busy { holder_epoch: 1, .. }
    ));
}

#[test]
fn same_mount_reclaim_is_idempotent_and_epoch_stable() {
    let tree = tree();
    let mut registry = ClaimRegistry::new(120);
    assert_eq!(
        registry.claim(&tree, 7, 77, 100, true, 0),
        ClaimDecision::Granted {
            epoch: 1,
            lease_secs: 120,
            granted_flags: 1
        }
    );
    // Same (uid, mount_id, root, flags) is idempotent: same epoch, remaining lease.
    assert_eq!(
        registry.claim(&tree, 7, 77, 100, true, 30 * NS_PER_SEC),
        ClaimDecision::Idempotent {
            epoch: 1,
            lease_secs: 90,
            granted_flags: 1
        }
    );
    assert_eq!(registry.entry(77).unwrap().last_seen_ns, 30 * NS_PER_SEC);
    // A different identity cannot impersonate the mount id.
    assert_eq!(
        registry.claim(&tree, 8, 77, 100, true, 31 * NS_PER_SEC),
        ClaimDecision::Eacces
    );
    // Different flags for the same mount id are not silently accepted.
    assert_eq!(
        registry.claim(&tree, 7, 77, 100, false, 31 * NS_PER_SEC),
        ClaimDecision::Eacces
    );
}

#[test]
fn expired_claims_revive_with_a_bumped_epoch() {
    let tree = tree();
    let mut registry = ClaimRegistry::new(120);
    let epoch = match registry.claim(&tree, 7, 77, 100, true, 0) {
        ClaimDecision::Granted { epoch, .. } => epoch,
        other => panic!("unexpected {other:?}"),
    };
    assert_eq!(registry.expire(120 * NS_PER_SEC), 0); // exactly at the lease
    assert_eq!(registry.expire(121 * NS_PER_SEC), 1); // past it
    assert_eq!(registry.claim_count(), 0);
    assert_eq!(registry.tombstone_count(), 1);

    // W7 resurrect-not-fence: the returning holder authenticates again and
    // re-claims the same root.  The server preserved the generation, so the
    // revival keeps the expired epoch (no move for the frozen client) and
    // clears the tombstone for the sweeper.
    assert_eq!(registry.authenticate(77, 122 * NS_PER_SEC), Ok(()));
    assert_eq!(registry.tombstone_count(), 1); // AUTH keeps the record
    let revived = match registry.claim(&tree, 7, 77, 100, true, 122 * NS_PER_SEC) {
        ClaimDecision::Granted { epoch, .. } => epoch,
        other => panic!("unexpected {other:?}"),
    };
    assert_eq!(revived, epoch);
    assert_eq!(registry.tombstone_count(), 0); // the re-claim clears it

    // While the revival is live, a second party on the same root stays busy
    // (the only real fence); after the release it claims a newer epoch.
    assert!(matches!(
        registry.claim(&tree, 9, 99, 100, true, 122 * NS_PER_SEC),
        ClaimDecision::Busy { .. }
    ));
    registry.release(77);
    let new_epoch = match registry.claim(&tree, 9, 99, 100, true, 122 * NS_PER_SEC) {
        ClaimDecision::Granted { epoch, .. } => epoch,
        other => panic!("unexpected {other:?}"),
    };
    assert!(new_epoch > revived);

    // A dead id that comes back on a DIFFERENT root is a new incarnation and
    // takes a fresh (bumped) epoch once its tombstone is read.
    registry.expire(122 * NS_PER_SEC + 121 * NS_PER_SEC);
    assert_eq!(registry.tombstone_count(), 1);
    let reborn = match registry.claim(&tree, 9, 99, 200, true, 243 * NS_PER_SEC) {
        ClaimDecision::Granted { epoch, .. } => epoch,
        other => panic!("unexpected {other:?}"),
    };
    assert!(reborn > new_epoch);
    assert_eq!(registry.tombstone_count(), 0);

    // Tombstones are bounded: after their TTL the id is forgotten by the
    // sweep even if it never returns.
    registry.release(99);
    assert!(matches!(
        registry.claim(&tree, 55, 55, 300, true, 243 * NS_PER_SEC),
        ClaimDecision::Granted { .. }
    ));
    registry.expire(243 * NS_PER_SEC + 121 * NS_PER_SEC);
    assert_eq!(registry.tombstone_count(), 1);
    registry.expire(243 * NS_PER_SEC + 121 * NS_PER_SEC + CLAIM_TOMBSTONE_TTL_NS + NS_PER_SEC);
    assert_eq!(registry.tombstone_count(), 0);
}

#[test]
fn release_frees_the_root_for_an_immediate_claim() {
    let tree = tree();
    let mut registry = ClaimRegistry::new(120);
    let first = match registry.claim(&tree, 7, 77, 100, true, 0) {
        ClaimDecision::Granted { epoch, .. } => epoch,
        other => panic!("unexpected {other:?}"),
    };
    registry.release(77);
    assert_eq!(registry.claim_count(), 0);
    let second = match registry.claim(&tree, 8, 88, 100, true, 1) {
        ClaimDecision::Granted { epoch, .. } => epoch,
        other => panic!("unexpected {other:?}"),
    };
    assert!(second > first);
}

#[test]
fn authenticate_refreshes_the_lease_of_a_known_mount() {
    let tree = tree();
    let mut registry = ClaimRegistry::new(120);
    assert!(matches!(
        registry.claim(&tree, 7, 77, 100, false, 0),
        ClaimDecision::Granted { .. }
    ));
    assert_eq!(registry.authenticate(77, 100 * NS_PER_SEC), Ok(()));
    assert_eq!(registry.expire(200 * NS_PER_SEC), 0);
    assert_eq!(registry.expire(221 * NS_PER_SEC), 1);
}

// ---- GCRA pacing ----------------------------------------------------------

const RATE_8GBIT: u64 = 8_000_000_000; // 1 GB/s in bytes

#[test]
fn gcra_admits_burst_without_sleeping_and_bounds_it() {
    let mut gcra = Gcra::new(Some(RATE_8GBIT));
    // 4 KiB at 1 GB/s costs 4096 ns; the 50 us burst admits 13 pages.
    for i in 0..13 {
        assert_eq!(gcra.plan(PAGE, 0).unwrap(), GcraPlan::Send, "page {i}");
    }
    assert_eq!(gcra.plan(PAGE, 0).unwrap(), GcraPlan::WaitUntil(3248));
    // After the wait, planning resumes.
    assert_eq!(gcra.plan(PAGE, 3248).unwrap(), GcraPlan::Send);
}

#[test]
fn gcra_rate_zero_pauses_and_never_errors() {
    let mut gcra = Gcra::new(Some(0));
    for now in [0u64, 1, NS_PER_SEC, 60 * NS_PER_SEC] {
        assert_eq!(gcra.plan(PAGE, now).unwrap(), GcraPlan::Paused);
    }
    // Zero-byte charges are free even while paused.
    assert_eq!(gcra.plan(0, 0).unwrap(), GcraPlan::Send);
}

#[test]
fn gcra_unlimited_forms_do_not_pace() {
    for rate in [None, Some(u64::MAX)] {
        let mut gcra = Gcra::new(rate);
        for _ in 0..1000 {
            assert_eq!(gcra.plan(1024 * 1024, 0).unwrap(), GcraPlan::Unlimited);
        }
    }
}

#[test]
fn gcra_rejects_oversized_charges_without_overflowing() {
    let mut gcra = Gcra::new(Some(1));
    assert_eq!(
        gcra.plan(1024 * 1024 + 1, 0).unwrap_err().code,
        libc::E2BIG
    );
    // A 1 MiB charge at 1 bit/s has an absurd duration but must stay exact.
    assert_eq!(gcra.plan(1024 * 1024, 0).unwrap(), GcraPlan::Send);
    match gcra.plan(PAGE, 0).unwrap() {
        GcraPlan::WaitUntil(until) => assert!(until > 0 && until < u64::MAX),
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn gcra_holds_the_60s_average_within_five_percent() {
    // 1 Gbit/s = 125 MB/s.
    let rate = 1_000_000_000u64;
    let mut gcra = Gcra::new(Some(rate));
    let mut now = 0u64;
    let mut sent = 0u64;
    let horizon = 60 * NS_PER_SEC;
    while now < horizon {
        match gcra.plan(1024 * 1024, now).unwrap() {
            GcraPlan::Send => sent += 1024 * 1024,
            GcraPlan::WaitUntil(until) => now = until,
            other => panic!("unexpected {other:?}"),
        }
    }
    let rate_bytes_per_s = rate / 8;
    let limit = rate_bytes_per_s * 60;
    assert!(sent <= limit + limit / 20, "sent {sent} exceeds 60s limit +5%");
    assert!(sent >= limit - limit / 20, "sent {sent} fell below 60s limit -5%");
}

#[test]
fn gcra_aggregates_across_16_threads() {
    let gcra = Arc::new(Mutex::new(Gcra::new(Some(RATE_8GBIT))));
    let now = Arc::new(AtomicU64::new(0));
    let sent = Arc::new(AtomicU64::new(0));
    let mut threads = Vec::new();
    for _ in 0..16 {
        let gcra = Arc::clone(&gcra);
        let now = Arc::clone(&now);
        let sent = Arc::clone(&sent);
        threads.push(std::thread::spawn(move || {
            for _ in 0..200 {
                let mut guard = gcra.lock().unwrap();
                let stamp = now.load(Ordering::SeqCst);
                match guard.plan(PAGE, stamp).unwrap() {
                    GcraPlan::Send => {
                        sent.fetch_add(PAGE, Ordering::SeqCst);
                    }
                    GcraPlan::WaitUntil(until) => {
                        now.fetch_max(until, Ordering::SeqCst);
                    }
                    other => panic!("unexpected {other:?}"),
                }
            }
        }));
    }
    for thread in threads {
        thread.join().unwrap();
    }
    let elapsed = now.load(Ordering::SeqCst);
    let bytes = sent.load(Ordering::SeqCst);
    let rate_bytes_per_s = RATE_8GBIT / 8;
    // The aggregate may sit at most one burst (max(4 KiB, rate x 50 us)) ahead
    // of the last observed wait time; the virtual clock only advances on waits.
    let burst_bytes = PAGE.max(rate_bytes_per_s * 50_000 / NS_PER_SEC);
    assert!(
        bytes <= rate_bytes_per_s * elapsed / NS_PER_SEC + 2 * burst_bytes,
        "aggregate {bytes} exceeded rate over {elapsed} ns"
    );
    assert!(bytes >= 1024 * 1024, "threads barely sent anything: {bytes}");
}

#[test]
fn writeback_dequeue_is_where_bytes_are_charged() {
    // A4: writes return after enqueue; the sender charges the rate limiter
    // when it dequeues.  1 MiB/s pace, 4 MiB queued at t=0.
    let rate = 8_000_000u64; // 1 MiB/s in bits/s
    let mut gcra = Gcra::new(Some(rate));
    let mut pending = 4 * 1024 * 1024u64;
    let mut now = 0u64;
    let mut dequeued_at_zero = 0u64;
    loop {
        if pending == 0 {
            break;
        }
        match gcra.plan(PAGE, now).unwrap() {
            GcraPlan::Send => {
                pending -= PAGE;
                if now == 0 {
                    dequeued_at_zero += PAGE;
                }
            }
            GcraPlan::WaitUntil(until) => now = until,
            other => panic!("unexpected {other:?}"),
        }
    }
    // Nothing beyond the burst was sent at the instant of the write.
    assert!(dequeued_at_zero > 0);
    assert!(dequeued_at_zero <= 64 * 1024, "burst too large: {dequeued_at_zero}");
    // All 4 MiB drained at the configured rate (~4 s), within 5 %.
    let expected = 4 * NS_PER_SEC;
    assert!(
        now + expected / 20 >= expected && now <= expected + expected / 20,
        "drain took {now} ns, expected ~{expected}"
    );
}

// ---- writepages batching --------------------------------------------------

fn pages(indices: &[u64]) -> Vec<DirtyPage> {
    indices.iter().map(|index| DirtyPage { index: *index }).collect()
}

#[test]
fn writepages_merges_contiguous_pages_into_one_frame() {
    let frames = plan_writeback(&pages(&[0, 1, 2, 3, 4, 5, 6, 7]), 64 * PAGE);
    assert_eq!(
        frames,
        vec![WritebackFrame {
            start_index: 0,
            pages: 8,
            bytes: 8 * PAGE
        }]
    );
}

#[test]
fn writepages_splits_at_the_one_mib_cap() {
    let indices: Vec<u64> = (0..300).collect();
    let frames = plan_writeback(&pages(&indices), 300 * PAGE);
    assert_eq!(frames.len(), 2);
    assert_eq!(frames[0].pages, 256);
    assert_eq!(frames[0].bytes, 1024 * 1024);
    assert_eq!(frames[1].start_index, 256);
    assert_eq!(frames[1].pages, 44);
    for frame in &frames {
        assert!(frame.bytes <= 1024 * 1024);
    }
}

#[test]
fn writepages_splits_on_holes_and_short_tails() {
    // A hole between 1 and 3 splits the run.
    let frames = plan_writeback(&pages(&[0, 1, 3, 4]), 64 * PAGE);
    assert_eq!(
        frames,
        vec![
            WritebackFrame {
                start_index: 0,
                pages: 2,
                bytes: 2 * PAGE
            },
            WritebackFrame {
                start_index: 3,
                pages: 2,
                bytes: 2 * PAGE
            },
        ]
    );
    // A short tail page is its own frame carrying only the valid bytes.
    let frames = plan_writeback(&pages(&[0, 1, 2, 3]), 3 * PAGE + 100);
    assert_eq!(
        frames,
        vec![
            WritebackFrame {
                start_index: 0,
                pages: 3,
                bytes: 3 * PAGE
            },
            WritebackFrame {
                start_index: 3,
                pages: 1,
                bytes: 100
            },
        ]
    );
    // Pages entirely past EOF are dropped, and an empty list sends nothing.
    assert!(plan_writeback(&pages(&[5, 6]), 4 * PAGE).is_empty());
    assert!(plan_writeback(&[], 4 * PAGE).is_empty());
}

#[test]
fn writepages_frames_stay_contiguous_and_bounded_for_any_input() {
    let dirty: Vec<u64> = vec![0, 1, 2, 4, 5, 7, 256, 257, 300, 301, 302];
    let frames = plan_writeback(&pages(&dirty), 400 * PAGE);
    let mut covered: BTreeSet<u64> = BTreeSet::new();
    for frame in &frames {
        assert!(frame.bytes <= 1024 * 1024);
        assert!(frame.pages >= 1);
        for offset in 0..u64::from(frame.pages) {
            assert!(covered.insert(frame.start_index + offset));
        }
    }
    assert_eq!(covered, dirty.into_iter().collect());
}

// ---- dirty-age policy -----------------------------------------------------

#[test]
fn dirty_age_classes_match_the_one_second_target_and_ten_second_hard_line() {
    assert_eq!(classify_dirty_age(0), DirtyAgeClass::Fresh);
    assert_eq!(classify_dirty_age(999), DirtyAgeClass::Fresh);
    assert_eq!(classify_dirty_age(1000), DirtyAgeClass::Late);
    assert_eq!(classify_dirty_age(9999), DirtyAgeClass::Late);
    assert_eq!(classify_dirty_age(10_000), DirtyAgeClass::OverHardLine);
    assert_eq!(classify_dirty_age(u64::MAX), DirtyAgeClass::OverHardLine);
}

// ---- page budget boundary (short-write regression) ------------------------

#[test]
fn page_budget_blocks_under_pressure_but_never_truncates_a_frame() {
    // The node saw a 1 MiB pwrite stop after 503808 bytes = 123 pages when
    // the page budget ran out mid-write.  The model has no failure outcome:
    // the frame completes by reclaiming and retrying.
    let mut budget = PageBudget::new(123);
    let mut reclaims = 0u32;
    let waits = budget.charge_frame(256, &mut |_used| {
        reclaims += 1;
        64
    });
    assert!(waits > 0, "budget pressure must block at least once");
    assert_eq!(reclaims as u64, waits);
    assert_eq!(budget.charged_pages(), 256, "the whole frame is charged");
    assert!(budget.used_pages() <= 123);
}

#[test]
fn sixteen_writers_complete_full_frames_under_a_shared_budget() {
    let mut budget = PageBudget::new(500);
    let writers = 16usize;
    let frame = 256u64;
    let mut remaining = vec![frame; writers];
    let mut completed = 0usize;
    let mut waits = 0u32;
    let mut rounds = 0u32;
    while completed < writers {
        rounds += 1;
        assert!(rounds < 1_000_000, "model failed to make progress");
        for index in 0..writers {
            if remaining[index] == 0 {
                continue;
            }
            if budget.try_charge_page() {
                remaining[index] -= 1;
                if remaining[index] == 0 {
                    completed += 1;
                }
            } else {
                waits += 1;
                let freed = budget.used_pages().min(128);
                budget.release_pages(freed);
                assert!(freed > 0, "reclaim must make progress");
            }
        }
    }
    assert_eq!(budget.charged_pages(), writers as u64 * frame);
    assert!(waits > 0, "a 500-page budget must block under 16 MiB of frames");
    assert!(budget.used_pages() <= 500);
}

#[test]
fn node_page_budget_shows_the_pressure_scenario() {
    // cache_bytes is the page budget; transport is charged separately.
    let budget = page_budget_bytes(268_435_456, 16, 4 * 1024 * 1024);
    assert_eq!(budget, 268_435_456);
    let workload = 16 * 160 * 1024 * 1024u64;
    assert!(budget < workload, "16 x 160 MiB must exceed the page budget");
}

#[test]
fn write_begin_skips_prefetch_for_full_and_eof_pages() {
    let page = 3 * PAGE;
    // Full-page overwrite of a brand-new page.
    assert_eq!(
        plan_write_begin(page, page, 4096, 0, false, false),
        Some(WriteBeginPlan::ZeroFill)
    );
    // Partial write inside the file must read the existing page.
    assert_eq!(
        plan_write_begin(page, page + 100, 100, page + 200, false, false),
        Some(WriteBeginPlan::Prefetch)
    );
    // A page starting at EOF holds no stored bytes: appends stay local even
    // when the offset is not page aligned (e.g. after a short write).
    assert_eq!(
        plan_write_begin(page, page + 100, 100, page, false, false),
        Some(WriteBeginPlan::ZeroFill)
    );
    // Dirty pages (mmap writes) are never zeroed away.
    assert_eq!(
        plan_write_begin(page, page + 100, 100, page, false, true),
        Some(WriteBeginPlan::Prefetch)
    );
    // Up-to-date pages need nothing.
    assert_eq!(plan_write_begin(page, page, 4096, page + 8192, true, false), None);
}

// ---- mount option budget --------------------------------------------------

#[test]
fn default_performance_profile_budget_is_exact() {
    let options = MountOptions::default();
    // 32 slots x (1 MiB payload + 2 x 4 MiB socket + 64 KiB overhead)
    let per_slot = 1024 * 1024 + 2 * DEFAULT_SOCK_BUF_BYTES + 64 * 1024;
    assert_eq!(options.slot_buffer_bytes().unwrap(), 32 * per_slot);
    assert_eq!(32 * per_slot, 304_087_040); // 290 MiB transport
    // cache_bytes is the page-cache budget and is accounted separately from
    // the transport; the 64 MiB default validates again (no cliff).
    assert_eq!(options.cache_bytes, 64 * 1024 * 1024);
    options.validate().unwrap();
    assert_eq!(options.minimum_cache_bytes().unwrap(), MIN_PAGE_BUDGET_BYTES);
    assert_eq!(
        options.transport_bytes().unwrap(),
        32 * per_slot + KERNEL_FIXED_RESERVE_BYTES
    );
}

#[test]
fn mount_data_renders_the_performance_profile_and_claim_flag() {
    let parsed = kernel::endpoint("192.0.2.10:9841").unwrap();
    let options = MountOptions {
        cache_bytes: 2 << 30,
        exclusive: true,
        ..MountOptions::default()
    };
    let data = kernel::mount_data(parsed, 9, 42, &options)
        .unwrap()
        .into_string()
        .unwrap();
    assert_eq!(
        data,
        "addr=192.0.2.10,port=9841,token_fd=9,root_ino=42,cache_bytes=2147483648,\
         rpc_slots=32,sock_buf_bytes=4194304,dirty_age_ms=1000,exclusive=1"
    );
}

// ---- WRITE_BATCH(32) frame planning ---------------------------------------

#[test]
fn discrete_runs_share_one_write_batch_frame() {
    // 32 scattered 4K pages -> one frame with 32 single-page records.
    let indices: Vec<u64> = (0..32).map(|i| i * 2).collect();
    let frames = plan_writeback_frames(&pages(&indices), 64 * PAGE);
    assert_eq!(frames.len(), 1);
    let frame = &frames[0];
    assert_eq!(frame.runs.len(), 32);
    assert_eq!(frame.payload, 32 * PAGE);
    assert_eq!(frame.wire_bytes, 4 + 32 * 28 + 32 * PAGE);
    assert!(frame.wire_bytes <= 1024 * 1024);
    for run in &frame.runs {
        assert_eq!(run.pages, 1);
    }
}

#[test]
fn batch_frames_split_at_the_record_and_wire_caps() {
    // 40 separated pages: the 32-record cap forces two frames.
    let indices: Vec<u64> = (0..40).map(|i| i * 3).collect();
    let frames = plan_writeback_frames(&pages(&indices), 200 * PAGE);
    assert_eq!(frames.len(), 2);
    assert_eq!(frames[0].runs.len(), 32);
    assert_eq!(frames[1].runs.len(), 8);
    // Every frame, batch overhead included, stays within one 1 MiB payload.
    let big: Vec<u64> = (0..300).map(|i| i * 2).collect();
    for frame in plan_writeback_frames(&pages(&big), 1000 * PAGE) {
        assert!(frame.wire_bytes <= 1024 * 1024);
        assert!(frame.runs.len() <= 32);
    }
}

#[test]
fn contiguous_pages_still_ride_a_single_plain_write() {
    let indices: Vec<u64> = (0..256).collect();
    let frames = plan_writeback_frames(&pages(&indices), 300 * PAGE);
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].runs.len(), 1);
    assert_eq!(frames[0].wire_bytes, 1024 * 1024); // one run: no batch overhead
}

// ---- transient vs fatal failures (C4 review F3) ---------------------------

#[test]
fn transient_backpressure_is_never_a_page_error() {
    for errno in [
        libc::EAGAIN,
        libc::EBUSY,
        libc::ETIMEDOUT,
        libc::EINTR,
        ERESTARTSYS_ERRNO,
        libc::ESHUTDOWN,
        libc::ECONNRESET,
        libc::EPIPE,
        libc::ENOTCONN,
    ] {
        assert_eq!(
            classify_io_failure(errno),
            IoFailureClass::Transient,
            "errno {errno}"
        );
    }
    for errno in [
        libc::EIO,
        libc::ENOSPC,
        libc::EPROTO,
        libc::ESTALE,
        libc::EACCES,
        libc::EROFS,
    ] {
        assert_eq!(
            classify_io_failure(errno),
            IoFailureClass::Fatal,
            "errno {errno}"
        );
    }
}

// ---- bounded budget admission (review F1/F4) ------------------------------

#[test]
fn budget_admission_escalates_after_stalled_reclaim() {
    let mut budget = PageBudget::new(4);
    let mut never = |_used: u64| 0u64;
    assert_eq!(
        budget.charge_frame_bounded(8, &mut never, 3),
        FrameCharge::Busy
    );

    let mut budget = PageBudget::new(4);
    let mut reclaim = |_used: u64| 4u64;
    assert_eq!(
        budget.charge_frame_bounded(8, &mut reclaim, 3),
        FrameCharge::Complete { waits: 1 }
    );
}

// ---- rate pause wake-up (review F2) ---------------------------------------

#[test]
fn rate_zero_pause_is_woken_by_a_remount() {
    let mut gcra = Gcra::new(Some(0));
    assert_eq!(gcra.plan(PAGE, 0).unwrap(), GcraPlan::Paused);
    gcra.set_rate(Some(8_000_000_000));
    assert_eq!(gcra.plan(PAGE, 0).unwrap(), GcraPlan::Send);
    gcra.set_rate(Some(0));
    assert_eq!(gcra.plan(PAGE, 0).unwrap(), GcraPlan::Paused);
}

// ---- UC-036: adaptive single-connection default & control preemption ------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RpcPrio {
    Urgent,
    Control,
    Bulk,
}

struct AdaptiveSlotModel {
    max_slots: usize,
    active_slots: usize,
    inuse: usize,
    ctrl_streak: usize,
    ctrl_streak_cap: usize,
    gain_pct: u64,
    queues: [std::collections::VecDeque<u64>; 3],
    scale_ups: u64,
    scale_rollbacks: u64,
    scale_downs: u64,
    ctrl_preemptions: u64,
}

impl AdaptiveSlotModel {
    fn new(max_slots: usize) -> Self {
        Self {
            max_slots,
            active_slots: 1,
            inuse: 0,
            ctrl_streak: 0,
            ctrl_streak_cap: 16,
            gain_pct: 15,
            queues: Default::default(),
            scale_ups: 0,
            scale_rollbacks: 0,
            scale_downs: 0,
            ctrl_preemptions: 0,
        }
    }

    fn has_waiters(&self) -> bool {
        self.queues.iter().any(|q| !q.is_empty())
    }

    fn submit(&mut self, id: u64, prio: RpcPrio) -> Option<u64> {
        if self.inuse < self.active_slots && !self.has_waiters() {
            self.inuse += 1;
            return Some(id);
        }
        let idx = match prio {
            RpcPrio::Urgent => 0,
            RpcPrio::Control => 1,
            RpcPrio::Bulk => 2,
        };
        self.queues[idx].push_back(id);
        None
    }

    fn complete_one(&mut self) -> Option<u64> {
        assert!(self.inuse > 0);
        self.inuse -= 1;
        if self.inuse >= self.active_slots {
            return None;
        }
        let bulk_waiting = !self.queues[2].is_empty();
        let next = if bulk_waiting && self.ctrl_streak >= self.ctrl_streak_cap {
            self.ctrl_streak = 0;
            self.queues[2].pop_front()
        } else if let Some(id) = self.queues[0].pop_front() {
            if bulk_waiting {
                self.ctrl_streak += 1;
                self.ctrl_preemptions += 1;
            }
            Some(id)
        } else if let Some(id) = self.queues[1].pop_front() {
            if bulk_waiting {
                self.ctrl_streak += 1;
                self.ctrl_preemptions += 1;
            }
            Some(id)
        } else if let Some(id) = self.queues[2].pop_front() {
            self.ctrl_streak = 0;
            Some(id)
        } else {
            None
        };
        if next.is_some() {
            self.inuse += 1;
        }
        next
    }

    fn evaluate_probe(
        &mut self,
        base_rate: u64,
        base_total_ns: u64,
        base_rpc_ns: u64,
        probe_rate: u64,
        probe_total_ns: u64,
        probe_rpc_ns: u64,
        conn_rejected: bool,
    ) -> bool {
        if self.active_slots >= self.max_slots {
            return false;
        }
        self.active_slots += 1;
        if conn_rejected {
            self.active_slots -= 1;
            self.scale_rollbacks += 1;
            return false;
        }
        let rate_gain = probe_rate * 100 >= base_rate * (100 + self.gain_pct);
        let lat_gain = probe_total_ns * 100 <= base_total_ns * (100 - self.gain_pct)
            && probe_rpc_ns * 100 <= base_rpc_ns * 130;
        if rate_gain || lat_gain {
            self.scale_ups += 1;
            true
        } else {
            self.active_slots -= 1;
            self.scale_rollbacks += 1;
            false
        }
    }

    fn idle_tick(&mut self) -> bool {
        if self.active_slots > 1 && self.inuse < self.active_slots && !self.has_waiters() {
            self.active_slots -= 1;
            self.scale_downs += 1;
            return true;
        }
        false
    }
}

#[test]
fn adaptive_conn_defaults_to_single_active_slot() {
    assert_eq!(dtfs_client::DEFAULT_RPC_CONNECTIONS, 1);
    let mut model = AdaptiveSlotModel::new(32);
    assert_eq!(model.active_slots, 1);
    for seq in 1..=64 {
        assert_eq!(model.submit(seq, RpcPrio::Control), Some(seq));
        assert_eq!(model.complete_one(), None);
    }
    assert_eq!(model.active_slots, 1);
    assert_eq!(model.scale_ups, 0);
}

#[test]
fn control_rpc_preempts_queued_bulk_with_starvation_bound() {
    let mut model = AdaptiveSlotModel::new(32);
    assert_eq!(model.submit(1, RpcPrio::Bulk), Some(1));
    // Enqueue 4 bulk frames, then 20 control ops and 1 urgent heartbeat.
    for id in 2..=5 {
        assert_eq!(model.submit(id, RpcPrio::Bulk), None);
    }
    for id in 100..120 {
        assert_eq!(model.submit(id, RpcPrio::Control), None);
    }
    assert_eq!(model.submit(999, RpcPrio::Urgent), None);

    // Urgent jumps ahead of both Control and Bulk.
    assert_eq!(model.complete_one(), Some(999));
    // Next 15 dispatches serve Control ahead of Bulk (total streak = 16).
    for expected in 100..115 {
        assert_eq!(model.complete_one(), Some(expected));
    }
    // 17th dispatch enforces the 16:1 anti-starvation guarantee for Bulk!
    assert_eq!(model.complete_one(), Some(2));
    // Then Control resumes ahead of remaining Bulk items.
    assert_eq!(model.complete_one(), Some(115));
    assert!(model.ctrl_preemptions >= 17);
}

#[test]
fn adaptive_conn_scales_up_only_on_verified_benefit() {
    let mut model = AdaptiveSlotModel::new(8);
    // Parallel server: rate nearly doubles (1000 -> 1850 ops/s) -> commit 1 -> 2.
    assert!(model.evaluate_probe(1000, 2000, 500, 1850, 1100, 520, false));
    assert_eq!(model.active_slots, 2);
    assert_eq!(model.scale_ups, 1);
    assert_eq!(model.scale_rollbacks, 0);

    // Serialized bottleneck: wait shifts into server rpc_ns (500 -> 1000ns),
    // total latency stays 2000ns, rate stays 1850 -> rollback 3 -> 2!
    assert!(!model.evaluate_probe(1850, 2000, 500, 1860, 1980, 1000, false));
    assert_eq!(model.active_slots, 2);
    assert_eq!(model.scale_rollbacks, 1);

    // Server conn_limit rejection -> immediate rollback!
    assert!(!model.evaluate_probe(1850, 2000, 500, 3000, 1000, 500, true));
    assert_eq!(model.active_slots, 2);
    assert_eq!(model.scale_rollbacks, 2);
}

#[test]
fn adaptive_conn_shrinks_back_to_one_when_idle() {
    let mut model = AdaptiveSlotModel::new(8);
    assert!(model.evaluate_probe(1000, 2000, 500, 1900, 1050, 510, false));
    assert!(model.evaluate_probe(1900, 1050, 510, 2700, 750, 520, false));
    assert_eq!(model.active_slots, 3);
    assert!(model.idle_tick());
    assert_eq!(model.active_slots, 2);
    assert!(model.idle_tick());
    assert_eq!(model.active_slots, 1);
    assert!(!model.idle_tick());
    assert_eq!(model.scale_downs, 2);
}
