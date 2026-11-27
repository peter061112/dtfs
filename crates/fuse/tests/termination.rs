//! SIGTERM/SIGINT handling: the daemon must unmount (and then release its
//! claim) instead of dying by the default signal action. This test binary
//! installs the process-wide guard itself and sends the signal to its own
//! process; the guard replaces the default disposition, so the harness
//! survives.
use dtfs_fuse::TerminationGuard;
use std::{sync::mpsc, time::Duration};

#[test]
fn sigterm_invokes_the_installed_unmount_action() {
    let (tx, rx) = mpsc::channel();
    let guard = TerminationGuard::install(move || {
        let _ = tx.send(());
    })
    .unwrap();
    assert_eq!(unsafe { libc::kill(libc::getpid(), libc::SIGTERM) }, 0);
    rx.recv_timeout(Duration::from_secs(2))
        .expect("termination action did not run");
    drop(guard);
}

#[test]
fn sigint_invokes_the_installed_unmount_action() {
    let (tx, rx) = mpsc::channel();
    let guard = TerminationGuard::install(move || {
        let _ = tx.send(());
    })
    .unwrap();
    assert_eq!(unsafe { libc::kill(libc::getpid(), libc::SIGINT) }, 0);
    rx.recv_timeout(Duration::from_secs(2))
        .expect("termination action did not run");
    drop(guard);
}
