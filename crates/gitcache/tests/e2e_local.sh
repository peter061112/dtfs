#!/usr/bin/env bash
# Local end-to-end fixture for the dtfs-gitcache crate.
#
# Runs entirely on one machine with a file:// upstream: creates a fixture
# repository, starts dtfs-gitcached on a temp socket, clones through
# dtfs-git, verifies fsck and refs, checks the warm->lazy transition, then
# tears the daemon down by pid. Intended to run inside the pinned dtfs-ci
# container after `cargo build -p dtfs-gitcache`.
#
# usage: tests/e2e_local.sh [BIN_DIR]
set -euo pipefail

bin_dir=${1:-target/debug}
bin_dir=$(cd "$bin_dir" && pwd)
daemon_bin=$bin_dir/dtfs-gitcached
cli_bin=$bin_dir/dtfs-git
for bin in "$daemon_bin" "$cli_bin"; do
  [[ -x $bin ]] || { echo "missing binary: $bin (cargo build -p dtfs-gitcache)" >&2; exit 2; }
done

work=$(mktemp -d /tmp/dtfs-gitcache-e2e.XXXXXX)
daemon_pid=""
export GIT_AUTHOR_NAME=fixture GIT_AUTHOR_EMAIL=fixture@example.invalid
export GIT_COMMITTER_NAME=fixture GIT_COMMITTER_EMAIL=fixture@example.invalid
cleanup() {
  if [[ -n $daemon_pid ]] && kill -0 "$daemon_pid" 2>/dev/null; then
    kill "$daemon_pid" 2>/dev/null || true
    wait "$daemon_pid" 2>/dev/null || true
  fi
  rm -rf "$work"
}
trap cleanup EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "PASS: $*"; }

# ---------- fixture upstream ----------
upstream=$work/upstream.git
src=$work/src
git init -q --initial-branch=main "$src"
mkdir -p "$src/dir"
printf 'hello\n' >"$src/README.md"
printf 'nested\n' >"$src/dir/file.txt"
git -C "$src" add -A
git -C "$src" -c user.name=t -c user.email=t@t commit -qm one
printf 'second\n' >>"$src/README.md"
git -C "$src" -c user.name=t -c user.email=t@t commit -qam two
git -C "$src" branch feature/x
git -C "$src" tag -a v1 -m v1 HEAD~1
git clone -q --bare "$src" "$upstream"
git -C "$upstream" symbolic-ref HEAD refs/heads/main

# ---------- daemon config ----------
cache=$work/cache
state=$work/state
socket=$work/control.sock
cat >"$work/config.json" <<JSON
{
  "cache_root": "$cache",
  "state_dir": "$state",
  "socket": "$socket",
  "metrics_file": "$state/metrics.prom",
  "defaults": {
    "refresh_interval_s": 1,
    "idle_timeout_s": 3,
    "fetch_timeout_s": 30,
    "backoff_base_s": 1,
    "backoff_max_s": 4
  },
  "repos": [
    {
      "name": "fixture",
      "url": "file://$upstream",
      "hot_branches": ["main"]
    },
    {
      "name": "fixture-lazy",
      "url": "file://$upstream",
      "hot_branches": []
    }
  ]
}
JSON

"$daemon_bin" check --config "$work/config.json" >"$work/check.out" || true

# ---------- run daemon ----------
"$daemon_bin" run --config "$work/config.json" >"$work/daemon.log" 2>&1 &
daemon_pid=$!

for _ in $(seq 1 100); do
  [[ -S $socket ]] && break
  sleep 0.1
done
[[ -S $socket ]] || { cat "$work/daemon.log" >&2; fail "daemon socket never appeared"; }

# Wait for the first fetch of every repo to land.
for _ in $(seq 1 100); do
  if "$cli_bin" status --config "$work/config.json" --json 2>/dev/null |
      python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if all(r["snapshot_at"] for r in d["repos"]) else 1)'; then
    break
  fi
  sleep 0.2
done
pass "daemon ready and first fetch landed"

# ---------- interception contract: pack pins + selftest ----------
pin=$(git --git-dir "$cache/fixture.git" config --get pack.threads)
[[ $pin == "1" ]] || fail "pack.threads pin missing on mirror (got ${pin:-unset})"
pass "mirror carries pack.threads=1"

"$daemon_bin" selftest --config "$work/config.json" --repo fixture --workdir "$work/selftest" \
  >"$work/selftest.json" || { cat "$work/selftest.json" >&2; fail "selftest"; }
grep -q '"pins_ok": true' "$work/selftest.json" || { cat "$work/selftest.json" >&2; fail "selftest pins"; }
grep -q '"hardlink_object_inodes_equal": true' "$work/selftest.json" || { cat "$work/selftest.json" >&2; fail "selftest hardlink"; }
pass "selftest: pins ok, hardlink clone shares pack inodes"

# ---------- clone (reference, no checkout) ----------
mirror_sha=$(git -C "$upstream" rev-parse refs/heads/main)
"$cli_bin" clone fixture "$work/c1" --no-checkout --config "$work/config.json" --verify \
  >"$work/clone1.out" || { cat "$work/clone1.out" "$work/daemon.log" >&2; fail "clone c1"; }
[[ $(git -C "$work/c1" rev-parse refs/remotes/origin/main) == "$mirror_sha" ]] || fail "c1 main sha mismatch"
[[ -s $work/c1/.git/objects/info/alternates ]] || fail "c1 missing alternates"
git -C "$work/c1" fsck --full --strict --no-progress >/dev/null
pass "reference clone + fsck"

# ---------- clone (full checkout) ----------
"$cli_bin" clone fixture "$work/c2" --config "$work/config.json" >"$work/clone2.out" ||
  { cat "$work/clone2.out" "$work/daemon.log" >&2; fail "clone c2"; }
[[ -f $work/c2/README.md && -f $work/c2/dir/file.txt ]] || fail "c2 working tree incomplete"
[[ $(git -C "$work/c2" rev-parse HEAD) == "$mirror_sha" ]] || fail "c2 HEAD mismatch"
git -C "$work/c2" fsck --full --no-progress >/dev/null
pass "full clone populated and fsck-clean"

# push url points at the upstream, fetch url at the mirror
push_url=$(git -C "$work/c2" remote get-url --push origin)
fetch_url=$(git -C "$work/c2" remote get-url origin)
[[ $push_url == "file://$upstream" || $push_url == "$upstream" ]] || fail "push url not upstream: $push_url"
[[ $fetch_url == file://*fixture.git ]] || fail "fetch url not mirror: $fetch_url"
pass "fetch goes to mirror, push goes upstream"

# ---------- warm non-hot branch, then lazy (repo without hot branches) ----------
lazy_fetch_ok() {
  "$cli_bin" status --config "$work/config.json" --repo fixture-lazy --json |
    python3 -c 'import json,sys; print(json.load(sys.stdin)["repos"][0]["totals"]["fetch_ok"])'
}
fetch_ok_start=$(lazy_fetch_ok)
sleep 6
[[ $(lazy_fetch_ok) == "$fetch_ok_start" ]] ||
  fail "lazy repo polled upstream without client access"
pass "lazy repo performs no upstream fetch without access"

"$cli_bin" warm fixture-lazy:feature/x --config "$work/config.json" >"$work/warm.out" ||
  { cat "$work/warm.out" "$work/daemon.log" >&2; fail "warm feature/x"; }
grep -q 'state=warm' "$work/warm.out" || { cat "$work/warm.out" >&2; fail "feature/x not warm after warm"; }
fetch_ok_warm=$(lazy_fetch_ok)
[[ $fetch_ok_warm -gt $fetch_ok_start ]] || fail "warm did not trigger a refresh"
pass "warm on non-hot branch triggers refresh"

# idle_timeout_s=3, refresh 1s: polling stops shortly after idle again.
sleep 6
fetch_ok_a=$(lazy_fetch_ok)
sleep 4
fetch_ok_b=$(lazy_fetch_ok)
[[ $fetch_ok_a == "$fetch_ok_b" ]] || fail "lazy window still fetching: $fetch_ok_a -> $fetch_ok_b"
pass "lazy stops upstream fetches (fetch_ok stayed $fetch_ok_a)"

# access again -> refresh resumes
"$cli_bin" warm fixture-lazy:feature/x --config "$work/config.json" >/dev/null ||
  fail "re-warm failed"
[[ $(lazy_fetch_ok) -gt $fetch_ok_b ]] || fail "re-access after lazy did not refresh"
pass "re-access after lazy triggers refresh"

# ---------- unknown branch is refused ----------
if "$cli_bin" clone fixture "$work/c3" --branch no-such-branch --config "$work/config.json" \
  >"$work/clone3.out" 2>&1; then
  fail "clone of unknown branch unexpectedly succeeded"
fi
pass "unknown branch refused"

# ---------- B14-C2: stale upstream rollback is held back ----------
# Same URL, older tip (the B14 stale-mirror shape). The daemon's next refresh
# must not rewind the cached branch; the attempt is surfaced as held_back.
stale_sha=$(git -C "$upstream" rev-parse refs/heads/main~1)
git -C "$upstream" update-ref refs/heads/main "$stale_sha"
held_back_visible() {
  "$cli_bin" status --config "$work/config.json" --repo fixture --json |
    python3 -c 'import json,sys
d=json.load(sys.stdin)["repos"][0]
sys.exit(0 if any(h.get("refname")=="refs/heads/main" for h in d.get("held_back") or []) else 1)'
}
for _ in $(seq 1 100); do
  held_back_visible && break
  sleep 0.2
done
held_back_visible || {
  "$cli_bin" status --config "$work/config.json" --json >&2
  fail "stale upstream rollback was not detected as held_back"
}
[[ $(git --git-dir "$cache/fixture.git" rev-parse refs/heads/main) == "$mirror_sha" ]] ||
  fail "mirror main rewound to the stale upstream tip"
"$cli_bin" clone fixture "$work/c5" --config "$work/config.json" >"$work/clone5.out" ||
  { cat "$work/clone5.out" "$work/daemon.log" >&2; fail "clone after stale upstream"; }
[[ $(git -C "$work/c5" rev-parse HEAD) == "$mirror_sha" ]] ||
  fail "stale upstream changed the cached identity"
grep -q '"identity_verified": true' "$work/c5/.git/dtfs-clone.json" ||
  { cat "$work/c5/.git/dtfs-clone.json" >&2; fail "clone identity not verified"; }
git -C "$work/c5" fsck --full --no-progress >/dev/null || fail "clone fsck after stale upstream"
pass "stale upstream rollback held back; cached identity intact and verified"

# ---------- B14-C2: offline warm clone; cold miss fails closed ----------
mv "$upstream" "$work/upstream.away"
if "$cli_bin" clone fixture "$work/c5b" --branch no-such-branch --config "$work/config.json" \
  >"$work/clone-coldmiss.out" 2>&1; then
  fail "cold-miss branch clone succeeded while the upstream is offline"
fi
if [[ -d $work/c5b ]]; then
  head_sha=$(git -C "$work/c5b" rev-parse --verify --quiet HEAD || true)
  [[ -z $head_sha ]] || fail "cold miss produced a resolvable HEAD ($head_sha)"
fi
if "$cli_bin" clone ghost-repo "$work/c6" --config "$work/config.json" \
  >"$work/clone-ghost.out" 2>&1; then
  fail "unknown repo clone unexpectedly succeeded"
fi
[[ ! -e $work/c6 || -z $(ls -A "$work/c6" 2>/dev/null) ]] ||
  fail "unknown repo clone left a populated target"
"$cli_bin" clone fixture "$work/c7" --config "$work/config.json" >"$work/clone7.out" ||
  { cat "$work/clone7.out" "$work/daemon.log" >&2; fail "offline warm clone"; }
[[ $(git -C "$work/c7" rev-parse HEAD) == "$mirror_sha" ]] ||
  fail "offline warm clone identity moved"
grep -q '"identity_verified": true' "$work/c7/.git/dtfs-clone.json" ||
  fail "offline clone identity not verified"
git -C "$work/c7" fsck --full --no-progress >/dev/null || fail "offline clone fsck"
pass "offline warm clone served from cache; cold miss failed closed"

# ---------- epoch repack ----------
"$daemon_bin" repack --config "$work/config.json" --repo fixture >"$work/repack.out" ||
  { cat "$work/repack.out" "$work/daemon.log" >&2; fail "repack"; }
"$cli_bin" clone fixture "$work/c4" --no-checkout --config "$work/config.json" --verify \
  >"$work/clone4.out" || { cat "$work/clone4.out" "$work/daemon.log" >&2; fail "clone after repack"; }
[[ $(git -C "$work/c4" rev-parse refs/remotes/origin/main) == "$mirror_sha" ]] ||
  fail "sha changed across epoch repack (mirror was not append-only)"
git -C "$work/c2" fsck --full --no-progress >/dev/null ||
  fail "pre-repack clone broke after epoch rotation (old epoch was pruned)"
pass "epoch repack keeps clones valid"

echo "ALL PASS"
