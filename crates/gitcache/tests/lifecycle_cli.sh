#!/usr/bin/env bash
# End-to-end lifecycle test for the git-cache CLI: install / sync / prune.
#
# Runs against the built `dtfs-gitcached` binary with a local file:// upstream
# only (no network, no DTFS mount, no root). Complements the Rust unit tests
# (install.rs, prune.rs, mirror_refs.rs) with the real command surface:
#
#   * install (file scope) renders the insteadOf include, registers it, is
#     idempotent, and uninstalls cleanly;
#   * the scripts/install-gitconfig.sh wrapper delegates correctly;
#   * sync creates the epoch mirror through the same load path as `run`,
#     fetches once, pins pack.threads=1, and re-syncs forward;
#   * a failing upstream makes sync exit non-zero (fail closed);
#   * prune keeps the live epoch and removes expired/foreign epochs, dry-run
#     removes nothing, --stale removes an unconfigured mirror and never a
#     non-layout link.
#
# usage: lifecycle_cli.sh <path-to-dtfs-gitcached> [--wrapper PATH]
set -euo pipefail

BIN=${1:?usage: lifecycle_cli.sh <dtfs-gitcached> [--wrapper install-gitconfig.sh]}
shift
WRAPPER=""
while [[ $# -gt 0 ]]; do
  case $1 in
    --wrapper) WRAPPER=$2; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
[[ -x $BIN ]] || { echo "not executable: $BIN" >&2; exit 2; }
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")

T=$(mktemp -d /tmp/gitcache-lifecycle.XXXXXX)
cleanup() { rm -rf "$T"; }
trap cleanup EXIT

pass=0
fail=0
ok() { pass=$((pass + 1)); printf 'PASS %s\n' "$*"; }
bad() { fail=$((fail + 1)); printf 'FAIL %s\n' "$*"; }
check() { # check <description> <command...>
  local desc=$1
  shift
  if "$@" >/dev/null 2>&1; then ok "$desc"; else bad "$desc"; fi
}
check_eq() { # check_eq <description> <expected> <actual>
  if [[ $2 == "$3" ]]; then ok "$1"; else bad "$1 (expected '$2', got '$3')"; fi
}

GITENV=(
  GIT_CONFIG_NOSYSTEM=1
  GIT_TERMINAL_PROMPT=0
  GIT_AUTHOR_NAME=fixture GIT_AUTHOR_EMAIL=fixture@example.invalid
  GIT_COMMITTER_NAME=fixture GIT_COMMITTER_EMAIL=fixture@example.invalid
)
gitq() { env "${GITENV[@]}" HOME="$T" git -c init.defaultBranch=main "$@"; }

# ---- fixture: a deterministic local upstream --------------------------------
mkdir -p "$T/work"
gitq -C "$T/work" init -q
mkdir -p "$T/work/dir"
printf 'one\n' >"$T/work/README"
printf 'two\n' >"$T/work/dir/file.txt"
gitq -C "$T/work" add -A
gitq -C "$T/work" commit -q -m one
gitq -C "$T/work" clone -q --bare "$T/work" "$T/upstream.git"
gitq -C "$T/work" remote add up "$T/upstream.git" 2>/dev/null || true

CFG=$T/config.json
cat >"$CFG" <<JSON
{
  "cache_root": "$T/mirrors",
  "state_dir": "$T/state",
  "socket": "$T/sock",
  "metrics_file": null,
  "defaults": {"retain_epoch_days": 0, "refresh_interval_s": 15, "idle_timeout_s": 1800},
  "repos": [
    {
      "name": "seed",
      "url": "file://$T/upstream.git",
      "default_branch": "main",
      "path": "sre/seed",
      "refspecs": ["+refs/heads/main:refs/heads/main"]
    }
  ]
}
JSON

# ---- install (file scope) ---------------------------------------------------
SYSCFG=$T/sys.gitconfig
CONF=$T/include.conf
"$BIN" install --config "$CFG" --gitconfig "$SYSCFG" --conf "$CONF" >"$T/install.json" \
  || bad "install failed"
check "install wrote the include file" test -f "$CONF"
check "include has an insteadOf mapping" grep -q 'insteadOf = file://'"$T"'/' "$CONF"
check_eq "include is registered" "$CONF" \
  "$(git config --file "$SYSCFG" --get-all include.path)"
"$BIN" install --config "$CFG" --gitconfig "$SYSCFG" --conf "$CONF" >/dev/null \
  || bad "second install failed"
check_eq "install is idempotent" "1" \
  "$(git config --file "$SYSCFG" --get-all include.path | wc -l)"
# The fixture has no mirror link yet, so no safe.directory is expected.

# ---- wrapper delegation -----------------------------------------------------
if [[ -n $WRAPPER ]]; then
  wdir=$T/wrapbin
  mkdir -p "$wdir"
  cp "$WRAPPER" "$wdir/install-gitconfig.sh"
  cp "$BIN" "$wdir/dtfs-gitcached"
  WSYSCFG=$T/wsys.gitconfig
  WCONF=$T/wrap.conf
  "$wdir/install-gitconfig.sh" --config "$CFG" --gitconfig "$WSYSCFG" --conf "$WCONF" \
    >/dev/null || bad "wrapper install failed"
  check_eq "wrapper registered the include" "$WCONF" \
    "$(git config --file "$WSYSCFG" --get-all include.path)"
fi

# ---- sync creates the mirror and pins pack.threads=1 -----------------------
"$BIN" sync --config "$CFG" --json >"$T/sync1.json" || bad "sync failed"
LINK=$T/mirrors/sre/seed.git
check "sync created the stable link" test -L "$LINK"
check_eq "sync fetched upstream main" \
  "$(gitq -C "$T/work" rev-parse main)" \
  "$(git --git-dir "$LINK" rev-parse main)"
check_eq "pack.threads pinned to 1" "1" \
  "$(git --git-dir "$LINK" config --get pack.threads)"
check_eq "fetch.unpackLimit pinned to 1" "1" \
  "$(git --git-dir "$LINK" config --get fetch.unpackLimit)"

# A second upstream commit must advance the mirror on re-sync.
printf 'three\n' >"$T/work/dir/file.txt"
gitq -C "$T/work" commit -q -am two
gitq -C "$T/work" push -q up main
"$BIN" sync --config "$CFG" --json >"$T/sync2.json" || bad "second sync failed"
check_eq "re-sync advanced the mirror" \
  "$(gitq -C "$T/work" rev-parse main)" \
  "$(git --git-dir "$LINK" rev-parse main)"

# ---- sync fails closed on an unreachable upstream --------------------------
sed "s#file://$T/upstream.git#file://$T/absent.git#" "$CFG" >"$T/bad.json"
if "$BIN" sync --config "$T/bad.json" --json >/dev/null 2>&1; then
  bad "sync with an absent upstream must exit non-zero"
else
  ok "sync with an absent upstream exits non-zero"
fi

# ---- prune ------------------------------------------------------------------
# Expired epoch (layout-valid), a foreign entry, and a stale repo mirror.
OLD=$T/mirrors/epochs/sre-seed-e1000000000.git
mkdir -p "$OLD"
mkdir -p "$T/mirrors/epochs/notes.txt"
mkdir -p "$T/mirrors/epochs/sre-gone-e123.git"
mkdir -p "$T/mirrors/sre"
ln -sfn ../epochs/sre-gone-e123.git "$T/mirrors/sre/gone.git"

"$BIN" prune --config "$CFG" --dry-run --json >"$T/prune-dry.json" || bad "prune dry-run failed"
check "dry-run reports the expired epoch" grep -q "$OLD" "$T/prune-dry.json"
check "dry-run removed nothing" test -d "$OLD"

"$BIN" prune --config "$CFG" --json >"$T/prune1.json" || bad "prune failed"
check "expired epoch removed" test ! -e "$OLD"
check "foreign notes.txt untouched" test -d "$T/mirrors/epochs/notes.txt"
check "current epoch still resolves" git --git-dir "$LINK" rev-parse main
check "stale mirror survives without --stale" test -L "$T/mirrors/sre/gone.git"

"$BIN" prune --config "$CFG" --stale --json >"$T/prune2.json" || bad "prune --stale failed"
check "stale link removed" test ! -e "$T/mirrors/sre/gone.git"
check "stale epochs removed" test ! -e "$T/mirrors/epochs/sre-gone-e123.git"
check "current mirror untouched by --stale" git --git-dir "$LINK" rev-parse main

# --repo + --stale is refused (whole-cache safety).
if "$BIN" prune --config "$CFG" --repo seed --stale >/dev/null 2>&1; then
  bad "prune --repo --stale must be refused"
else
  ok "prune --repo --stale is refused"
fi

# ---- uninstall --------------------------------------------------------------
"$BIN" install --config "$CFG" --gitconfig "$SYSCFG" --conf "$CONF" --uninstall \
  >/dev/null || bad "uninstall failed"
check "uninstall removed the include file" test ! -e "$CONF"
check_eq "uninstall removed include.path" "" \
  "$(git config --file "$SYSCFG" --get-all include.path 2>/dev/null || true)"

printf '\n%d passed, %d failed\n' "$pass" "$fail"
[[ $fail -eq 0 ]]
