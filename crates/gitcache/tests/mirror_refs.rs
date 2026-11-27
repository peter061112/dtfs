//! Mirror ref semantics under stale/rolled-back upstreams (B14-C2) and
//! deterministic epoch repacks (pack.threads=1 baseline).
//!
//! Real `git` child processes on plain temp directories: no daemon, no
//! network, no DTFS mount. Each test builds its own upstream and mirror so
//! the assertions are about the crate's ref-application rules, not about a
//! shared fixture.

use dtfs_gitcache::config::{Defaults, RepoCfg};
use dtfs_gitcache::mirror::{
    self, ensure_mirror, fetch, read_pack_pins, repack_epoch, GitCtx, Mirror, PACK_PINS,
};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_base(tag: &str) -> PathBuf {
    let base = std::env::temp_dir().join(format!(
        "dtfs-gitcache-it-{tag}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&base).unwrap();
    base
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("HOME", dir)
        .env("GIT_AUTHOR_NAME", "fixture")
        .env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
        .env("GIT_COMMITTER_NAME", "fixture")
        .env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
        .env("GIT_AUTHOR_DATE", "2026-01-01T00:00:00Z")
        .env("GIT_COMMITTER_DATE", "2026-01-01T00:00:00Z")
        .output()
        .unwrap_or_else(|e| panic!("spawn git {args:?}: {e}"));
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

/// Work repo with two commits on `main`, a lightweight tag `v1` at the first
/// commit and a `feature` branch at the tip; returns a bare upstream clone.
fn build_upstream(base: &Path) -> (PathBuf, PathBuf, String, String) {
    let work = base.join("work");
    std::fs::create_dir_all(&work).unwrap();
    git(&work, &["init", "-q", "-b", "main"]);
    std::fs::write(work.join("a.txt"), b"one\n").unwrap();
    git(&work, &["add", "-A"]);
    git(&work, &["commit", "-q", "-m", "one"]);
    let c1 = git(&work, &["rev-parse", "HEAD"]);
    git(&work, &["tag", "v1"]);
    std::fs::write(work.join("b.txt"), b"two\n").unwrap();
    git(&work, &["add", "-A"]);
    git(&work, &["commit", "-q", "-m", "two"]);
    let c2 = git(&work, &["rev-parse", "HEAD"]);
    git(&work, &["branch", "feature"]);
    let upstream = base.join("upstream.git");
    git(
        base,
        &[
            "clone",
            "-q",
            "--bare",
            work.to_str().unwrap(),
            upstream.to_str().unwrap(),
        ],
    );
    git(&upstream, &["symbolic-ref", "HEAD", "refs/heads/main"]);
    (work, upstream, c1, c2)
}

fn repo_cfg(upstream: &Path) -> RepoCfg {
    serde_json::from_value(serde_json::json!({
        "name": "fixture",
        "url": format!("file://{}", upstream.display()),
        "default_branch": "main",
    }))
    .unwrap()
}

fn open_mirror(cache_root: &Path, repo: &RepoCfg, home: &Path) -> (Mirror, GitCtx) {
    std::fs::create_dir_all(home).unwrap();
    let m = Mirror::new(cache_root, &repo.effective_path());
    let ctx = GitCtx::new(home.to_path_buf(), None, None, None);
    ensure_mirror(&m, repo, &ctx).unwrap();
    (m, ctx)
}

fn ref_value(m: &Mirror, name: &str, ctx: &GitCtx) -> Option<String> {
    let out = mirror::run_git(
        ctx,
        &[
            "--git-dir".into(),
            m.git_dir(),
            "rev-parse".into(),
            "--verify".into(),
            "--quiet".into(),
            name.into(),
        ],
        std::time::Duration::from_secs(30),
    )
    .unwrap();
    if out.success {
        Some(out.stdout_string().trim().to_string())
    } else {
        None
    }
}

#[test]
fn fetch_advances_but_never_rewinds_a_cached_branch() {
    let base = temp_base("rewind");
    let (work, upstream, c1, c2) = build_upstream(&base);
    let repo = repo_cfg(&upstream);
    let r = repo.resolve(&Defaults::default());
    let home = base.join("home");
    let (m, ctx) = open_mirror(&base.join("cache"), &repo, &home);

    // First fetch creates every ref from the staged namespace.
    let out = fetch(&m, &repo, &r, &ctx).unwrap();
    assert!(out.held_back.is_empty(), "{:?}", out.held_back);
    assert_eq!(out.advanced, 3, "main + feature + v1");
    assert_eq!(ref_value(&m, "refs/heads/main", &ctx).as_deref(), Some(c2.as_str()));
    assert_eq!(ref_value(&m, "refs/heads/feature", &ctx).as_deref(), Some(c2.as_str()));
    assert_eq!(ref_value(&m, "refs/tags/v1", &ctx).as_deref(), Some(c1.as_str()));
    // Nothing outside the append-only policy may exist: no remote-tracking
    // refs from the implicit refmap and no staging residue.
    assert!(ref_value(&m, "refs/remotes/origin/main", &ctx).is_none());
    assert!(ref_value(&m, "refs/dtfs/incoming/heads/main", &ctx).is_none());
    let origin_fetch = mirror::run_git(
        &ctx,
        &[
            "--git-dir".into(),
            m.git_dir(),
            "config".into(),
            "--get".into(),
            "remote.origin.fetch".into(),
        ],
        std::time::Duration::from_secs(30),
    )
    .unwrap();
    assert!(!origin_fetch.success, "remote.origin.fetch refspec survived");

    // Stale upstream: the same URL now serves an older main tip, and the tag
    // was moved to a different commit. The fetch must succeed (the upstream
    // is reachable) but keep the cached identity for both.
    git(&upstream, &["update-ref", "refs/heads/main", &c1]);
    git(&upstream, &["update-ref", "refs/tags/v1", &c2]);
    let out = fetch(&m, &repo, &r, &ctx).unwrap();
    assert_eq!(out.advanced, 0, "nothing may advance");
    assert_eq!(out.held_back.len(), 2, "{:?}", out.held_back);
    let main_hold = out
        .held_back
        .iter()
        .find(|h| h.refname == "refs/heads/main")
        .expect("main held back");
    assert_eq!(main_hold.old, c2);
    assert_eq!(main_hold.new, c1);
    assert_eq!(main_hold.reason, "non-fast-forward");
    let tag_hold = out
        .held_back
        .iter()
        .find(|h| h.refname == "refs/tags/v1")
        .expect("tag held back");
    assert_eq!(tag_hold.reason, "ref-rewrite");
    assert_eq!(ref_value(&m, "refs/heads/main", &ctx).as_deref(), Some(c2.as_str()));
    assert_eq!(ref_value(&m, "refs/tags/v1", &ctx).as_deref(), Some(c1.as_str()));
    // The snapshot taken after the fetch reports the cached identity too.
    assert_eq!(out.refs.heads.get("main").map(String::as_str), Some(c2.as_str()));

    // A second fetch against the same stale upstream repeats the refusal
    // (staging namespace is pruned, not accumulated).
    let again = fetch(&m, &repo, &r, &ctx).unwrap();
    assert_eq!(again.held_back.len(), 2);

    // When the upstream history moves forward again from the cached tip the
    // mirror converges without operator intervention. The tag must be back at
    // its cached value too, otherwise it is (correctly) held again.
    git(&upstream, &["update-ref", "refs/tags/v1", &c1]);
    std::fs::write(work.join("c.txt"), b"three\n").unwrap();
    git(&work, &["add", "-A"]);
    git(&work, &["commit", "-q", "-m", "three"]);
    let c3 = git(&work, &["rev-parse", "HEAD"]);
    git(
        &work,
        &[
            "push",
            "-q",
            "--force",
            upstream.to_str().unwrap(),
            "main:main",
        ],
    );
    let out = fetch(&m, &repo, &r, &ctx).unwrap();
    assert!(out.held_back.is_empty(), "{:?}", out.held_back);
    assert_eq!(out.advanced, 1);
    assert_eq!(ref_value(&m, "refs/heads/main", &ctx).as_deref(), Some(c3.as_str()));
    std::fs::remove_dir_all(&base).ok();
}

#[test]
fn fetch_fails_closed_when_the_upstream_is_gone() {
    let base = temp_base("offline");
    let (_work, upstream, _c1, c2) = build_upstream(&base);
    let repo = repo_cfg(&upstream);
    let r = repo.resolve(&Defaults::default());
    let home = base.join("home");
    let (m, ctx) = open_mirror(&base.join("cache"), &repo, &home);
    fetch(&m, &repo, &r, &ctx).unwrap();

    // Upstream unavailable: the fetch is an error and no ref moves.
    std::fs::rename(&upstream, base.join("upstream.away")).unwrap();
    let err = fetch(&m, &repo, &r, &ctx)
        .err()
        .expect("fetch must fail when the upstream is gone");
    assert!(!err.0.is_empty());
    assert_eq!(ref_value(&m, "refs/heads/main", &ctx).as_deref(), Some(c2.as_str()));
    assert_eq!(ref_value(&m, "refs/heads/feature", &ctx).as_deref(), Some(c2.as_str()));
    // A clone served from the mirror still resolves the cached identity and
    // passes fsck (offline warm clone, B14-C2 C1+C2 double evidence).
    let dest = base.join("offline-clone");
    let out = Command::new("git")
        .args(["clone", "-q", "--no-checkout"])
        .arg(format!("file://{}", m.link.display()))
        .arg(&dest)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("HOME", &home)
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(git(&dest, &["rev-parse", "HEAD"]), c2);
    git(&dest, &["fsck", "--full", "--no-progress"]);
    std::fs::remove_dir_all(&base).ok();
}

#[test]
fn repack_publishes_pack_pins_before_the_epoch_swap() {
    let base = temp_base("repackpins");
    let (_work, upstream, _c1, c2) = build_upstream(&base);
    let repo = repo_cfg(&upstream);
    let r = repo.resolve(&Defaults::default());
    let home = base.join("home");
    let (m, ctx) = open_mirror(&base.join("cache"), &repo, &home);
    fetch(&m, &repo, &r, &ctx).unwrap();

    // Simulate a config that lost the deterministic pins (manual edit on an
    // old epoch). repack_epoch must restore them in the *new* epoch before
    // publishing it, not leave a window where the live mirror is unpinned.
    let current = m.current_path().unwrap();
    for (key, _) in PACK_PINS {
        let _ = mirror::run_git(
            &ctx,
            &[
                "--git-dir".into(),
                current.display().to_string(),
                "config".into(),
                "--unset".into(),
                key.to_string(),
            ],
            std::time::Duration::from_secs(10),
        );
    }
    let lock_path = base.join("locks").join("fixture.fetch.lock");
    let outcome = repack_epoch(&m, &r, &ctx, &lock_path).unwrap();
    assert!(
        outcome.pins_repaired.iter().any(|k| k == "pack.threads"),
        "{:?}",
        outcome.pins_repaired
    );
    assert_eq!(outcome.pins_repaired.len(), PACK_PINS.len());
    // The live link now points at the fresh epoch, which carries every pin.
    let live = m.current_path().unwrap();
    assert_eq!(live.file_name(), outcome.path.file_name());
    let pins = read_pack_pins(&m.git_dir(), &ctx);
    for (key, expected) in PACK_PINS {
        assert_eq!(pins.get(*key).map(String::as_str), Some(*expected), "{key}");
    }
    assert_eq!(ref_value(&m, "refs/heads/main", &ctx).as_deref(), Some(c2.as_str()));
    std::fs::remove_dir_all(&base).ok();
}

#[test]
fn epoch_names_stay_unique_within_one_second() {
    let base = temp_base("epochs");
    let (_work, upstream, _c1, _c2) = build_upstream(&base);
    let repo = repo_cfg(&upstream);
    let r = repo.resolve(&Defaults::default());
    let home = base.join("home");
    let (m, ctx) = open_mirror(&base.join("cache"), &repo, &home);
    let initial = m
        .current_path()
        .unwrap()
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    fetch(&m, &repo, &r, &ctx).unwrap();
    let lock = base.join("locks").join("fixture.fetch.lock");
    // Two rotations inside the same wall-clock second (the old naming
    // collided with the epoch `ensure_mirror` had just created).
    let first = repack_epoch(&m, &r, &ctx, &lock).unwrap();
    let second = repack_epoch(&m, &r, &ctx, &lock).unwrap();
    assert_ne!(initial, first.path.file_name().unwrap().to_string_lossy());
    assert_ne!(first.epoch, second.epoch);
    assert_ne!(first.path, second.path);
    assert_eq!(
        m.current_path()
            .unwrap()
            .file_name()
            .unwrap()
            .to_string_lossy(),
        second.path.file_name().unwrap().to_string_lossy()
    );
    std::fs::remove_dir_all(&base).ok();
}

#[test]
fn repack_is_byte_deterministic_across_mirrors() {
    let base = temp_base("determinism");
    let (_work, upstream, _c1, _c2) = build_upstream(&base);
    let repo = repo_cfg(&upstream);
    let r = repo.resolve(&Defaults::default());
    let lock = base.join("locks").join("fixture.fetch.lock");

    let pack_set = |tag: &str| -> Vec<(String, Vec<u8>)> {
        let home = base.join(format!("home-{tag}"));
        let (m, ctx) = open_mirror(&base.join(format!("cache-{tag}")), &repo, &home);
        fetch(&m, &repo, &r, &ctx).unwrap();
        repack_epoch(&m, &r, &ctx, &lock).unwrap();
        let pack_dir = m.current_path().unwrap().join("objects/pack");
        let mut files: Vec<(String, Vec<u8>)> = std::fs::read_dir(&pack_dir)
            .unwrap()
            .flatten()
            .filter(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                name.ends_with(".pack") || name.ends_with(".idx")
            })
            .map(|e| {
                (
                    e.file_name().to_string_lossy().into_owned(),
                    std::fs::read(e.path()).unwrap(),
                )
            })
            .collect();
        files.sort_by(|a, b| a.0.cmp(&b.0));
        assert!(!files.is_empty(), "no packs produced");
        files
    };
    let first = pack_set("a");
    let second = pack_set("b");
    // Same objects + pinned single-threaded repack => identical pack bytes
    // (the dedup/hardlink baseline the m3/B14 matrices rely on).
    assert_eq!(
        first.iter().map(|(n, _)| n).collect::<Vec<_>>(),
        second.iter().map(|(n, _)| n).collect::<Vec<_>>(),
        "pack names differ"
    );
    assert!(first == second, "pack bytes differ between deterministic repacks");
    std::fs::remove_dir_all(&base).ok();
}
