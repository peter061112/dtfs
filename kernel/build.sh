#!/usr/bin/env bash
# Static module compilation only. This script never loads or mounts anything.
set -euo pipefail
dtfs_source=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
dtfs_kdir=${DTFS_KDIR:-}
dtfs_out=${DTFS_KERNEL_OUTPUT_DIR:-}
dtfs_with_srv=false
while [[ $# -gt 0 ]]; do
  case "$1" in
    --kdir) dtfs_kdir=$2; shift 2;;
    --output) dtfs_out=$2; shift 2;;
    --with-srv) dtfs_with_srv=true; shift;;
    *) echo 'usage: build.sh [--kdir KERNEL_HEADERS] [--output NEW_OUTPUT_DIRECTORY] [--with-srv]' >&2; exit 2;;
  esac
done

# Extract the target-kernel vermagic from a built module. Workers may run with
# a restricted PATH that omits /usr/sbin (where modinfo lives); fall back to
# scanning NUL-separated .modinfo entries directly.
dtfs_module_vermagic() {
  local module=$1 value=''
  if command -v modinfo >/dev/null 2>&1; then
    value=$(modinfo -F vermagic "$module" 2>/dev/null || true)
  fi
  if [[ -z "$value" ]]; then
    value=$(tr '\0' '\n' < "$module" | grep -m1 '^vermagic=' | sed 's/^vermagic=//' || true)
  fi
  printf '%s' "$value"
}

if [[ -z "$dtfs_kdir" ]]; then
  if [[ -d "/lib/modules/$(uname -r)/build" ]]; then
    dtfs_kdir="/lib/modules/$(uname -r)/build"
  elif [[ -d "/usr/src/linux-headers-$(uname -r)" ]]; then
    dtfs_kdir="/usr/src/linux-headers-$(uname -r)"
  else
    echo "Linux 6.8+ kbuild headers not found; install linux-headers-$(uname -r) or pass --kdir" >&2
    exit 1
  fi
fi
dtfs_kdir=$(realpath "$dtfs_kdir")
[[ -f "$dtfs_kdir/Module.symvers" && -f "$dtfs_kdir/.config" && -f "$dtfs_kdir/Makefile" ]] || { echo 'complete kernel kbuild headers (Module.symvers, .config, Makefile) required' >&2; exit 1; }
dtfs_krel=$(basename "$dtfs_kdir")
if [[ "$dtfs_krel" == linux-headers-* ]]; then
  dtfs_krel=${dtfs_krel#linux-headers-}
else
  dtfs_krel=$(make -s -C "$dtfs_kdir" kernelrelease)
fi

if [[ -n "${DTFS_KERNEL_CC:-}" ]]; then
  dtfs_cc=$DTFS_KERNEL_CC
else
  dtfs_cc=$(command -v gcc-13 || command -v gcc || true)
fi
[[ -x "$dtfs_cc" ]] || { echo "GCC compiler not found for target $dtfs_krel" >&2; exit 1; }

dtfs_jobs=${DTFS_KERNEL_BUILD_JOBS:-2}
[[ "$dtfs_jobs" =~ ^[1-8]$ ]] || { echo 'compile concurrency must be 1..8' >&2; exit 2; }
if [[ -z "$dtfs_out" ]]; then
  mkdir -p "$HOME/.cache/dtfs-kernel-builds"
  dtfs_out=$(mktemp -d "$HOME/.cache/dtfs-kernel-builds/build.XXXXXXXX")
else
  [[ ! -e "$dtfs_out" ]] || { echo 'output directory exists; preserving previous build evidence' >&2; exit 1; }
  mkdir -p "$dtfs_out"
fi
dtfs_out=$(realpath "$dtfs_out")
[[ "$dtfs_out" != "$dtfs_source" && "$dtfs_out" != "$dtfs_source/"* ]] || { echo 'build outputs must be outside kernel source' >&2; exit 1; }
for file in dtfs.c dtfs.h dtfs_cache_disk.h Makefile Kbuild; do
  [[ ! -f "$dtfs_source/$file" ]] || cp "$dtfs_source/$file" "$dtfs_out/$file"
done
[[ -f "$dtfs_out/dtfs.c" && ( -f "$dtfs_out/Makefile" || -f "$dtfs_out/Kbuild" ) ]] || { echo 'kernel implementation sources are missing' >&2; exit 1; }
export KBUILD_BUILD_USER=dtfs KBUILD_BUILD_HOST=builder
if ! make -C "$dtfs_kdir" M="$dtfs_out" CC="$dtfs_cc" HOSTCC="$dtfs_cc" \
  KCFLAGS="-ffile-prefix-map=$dtfs_out=. -fmacro-prefix-map=$dtfs_out=." -j "$dtfs_jobs" W=1 modules > "$dtfs_out/build.log" 2>&1; then
  tail -35 "$dtfs_out/build.log" >&2
  printf 'static compilation failed; preserved log: %s\n' "$dtfs_out/build.log" >&2
  exit 1
fi
[[ -s "$dtfs_out/dtfs.ko" ]] || { echo 'kbuild did not produce dtfs.ko' >&2; exit 1; }
dtfs_vermagic=$(dtfs_module_vermagic "$dtfs_out/dtfs.ko")
if [[ -z "$dtfs_vermagic" ]]; then
  echo 'warning: modinfo unavailable and no vermagic in .modinfo; skipping the target-kernel vermagic check' >&2
  dtfs_vermagic='unknown'
fi
[[ "$dtfs_vermagic" == unknown || "$dtfs_vermagic" = "$dtfs_krel "* ]] || { echo "module vermagic does not match target kernel $dtfs_krel" >&2; exit 1; }
dtfs_srv_out=''
dtfs_srv_source=''
dtfs_srv_vermagic=''
if [[ "$dtfs_with_srv" == true ]]; then
  dtfs_srv_source="$dtfs_source/srv"
  [[ -f "$dtfs_srv_source/build.sh" && -f "$dtfs_srv_source/dtfs_srv_core.c" ]] \
    || { echo '--with-srv requires kernel/srv sources' >&2; exit 1; }
  dtfs_srv_out="$dtfs_out/srv"
  if ! env PATH="/usr/sbin:/sbin:${PATH:-/usr/bin:/bin}" DTFS_KERNEL_CC="$dtfs_cc" \
      bash "$dtfs_srv_source/build.sh" --kdir "$dtfs_kdir" --output "$dtfs_srv_out" \
      > "$dtfs_out/srv-build.stdout.log" 2> "$dtfs_out/srv-build.stderr.log"; then
    cat "$dtfs_out/srv-build.stderr.log" >&2 || true
    [[ ! -f "$dtfs_srv_out/build.log" ]] || tail -35 "$dtfs_srv_out/build.log" >&2
    printf 'kernel service module compilation failed; preserved logs: %s %s\n' \
      "$dtfs_out/srv-build.stderr.log" "$dtfs_srv_out/build.log" >&2
    exit 1
  fi
  [[ -s "$dtfs_srv_out/dtfs_srv.ko" && -f "$dtfs_srv_out/build-receipt.json" ]] \
    || { echo 'kernel/srv build did not produce dtfs_srv.ko and its receipt' >&2; exit 1; }
  dtfs_srv_vermagic=$(dtfs_module_vermagic "$dtfs_srv_out/dtfs_srv.ko")
  [[ "$dtfs_srv_vermagic" = "$dtfs_krel "* ]] \
    || { echo "kernel service module vermagic does not match target kernel $dtfs_krel" >&2; exit 1; }
fi
python3 - "$dtfs_out" "$dtfs_kdir" "$dtfs_cc" "$dtfs_vermagic" "$dtfs_krel" "$dtfs_srv_out" "$dtfs_srv_source" "$dtfs_srv_vermagic" <<'PY'
import hashlib,json,platform,subprocess,sys,time
from pathlib import Path
out,kdir,cc,vermagic,krel,srv_out,srv_source,srv_vermagic=map(str,sys.argv[1:9])
def digest(path):
 with open(path,'rb') as stream:return hashlib.file_digest(stream,'sha256').hexdigest()
record={'created_unix':int(time.time()),'host':platform.node(),'host_kernel':platform.release(),'target_kernel':krel,'compiler':subprocess.check_output([cc,'--version'],text=True).splitlines()[0],'module_sha256':digest(Path(out)/'dtfs.ko'),'module_size':(Path(out)/'dtfs.ko').stat().st_size,'vermagic':vermagic,'module_symvers_sha256':digest(Path(kdir)/'Module.symvers'),'source_files':{p.name:digest(p) for p in Path(out).glob('*') if p.name in ('dtfs.c','dtfs.h','dtfs_cache_disk.h','Makefile','Kbuild')},'validation':'static compilation only','loaded':False,'mounted':False}
if srv_out:
    srv_dir=Path(srv_out)
    srv_src=Path(srv_source)
    try:
        srv=json.loads((srv_dir/'build-receipt.json').read_text())
    except (OSError,ValueError) as error:
        raise SystemExit(f'kernel service build receipt unreadable: {error}')
    srv_module=srv_dir/'dtfs_srv.ko'
    if not srv_module.is_file():
        raise SystemExit('kernel service module missing from build output')
    srv_sha=digest(srv_module)
    if srv.get('target_kernel')!=krel:
        raise SystemExit('kernel service receipt target kernel does not match the client receipt')
    if srv.get('module_sha256')!=srv_sha:
        raise SystemExit('kernel service module digest does not match its receipt')
    if srv.get('module_symvers_sha256')!=record.get('module_symvers_sha256'):
        raise SystemExit('kernel service receipt used different kernel headers')
    if srv.get('vermagic')!=srv_vermagic or not srv_vermagic.startswith(krel+' '):
        raise SystemExit('kernel service vermagic does not match its receipt and target kernel')
    srv_sources=srv.get('source_files')
    if not isinstance(srv_sources,dict) or not srv_sources:
        raise SystemExit('kernel service receipt has no source-file digests')
    expected={p.name for p in srv_src.iterdir() if p.is_file() and (p.suffix in ('.c','.h') or p.name in ('Makefile','Kbuild'))}
    expected.add('dtf1_proto.h')
    if set(srv_sources)!=expected:
        raise SystemExit(f'kernel service source set drift: {sorted(set(srv_sources)^expected)}')
    for name,want in srv_sources.items():
        source=(srv_src.parent/name) if name=='dtf1_proto.h' else (srv_src/name)
        if not source.is_file() or digest(source)!=want:
            raise SystemExit(f'kernel service source digest drift: {name}')
    record['server_module']={'module':'dtfs_srv.ko','stack':'kbuild','receipt':'srv/build-receipt.json','module_sha256':srv_sha,'size':srv_module.stat().st_size,'target_kernel':krel,'vermagic':srv_vermagic,'compiler':srv.get('compiler','unavailable'),'module_symvers_sha256':srv.get('module_symvers_sha256',''),'source_files':dict(sorted(srv_sources.items()))}
with (Path(out)/'build-receipt.json').open('x') as stream:json.dump(record,stream,indent=2);stream.write('\n')
PY
if [[ -n "$dtfs_srv_out" ]]; then
  printf '%s\n' "$dtfs_out/dtfs.ko" "$dtfs_srv_out/dtfs_srv.ko"
else
  printf '%s\n' "$dtfs_out/dtfs.ko"
fi
