#!/usr/bin/env bash
# Static build of the kernel-side DTFS FS core and DTF1 data plane
# (dtfs_srv.ko). This script never loads or mounts anything.
set -euo pipefail
dtfs_source=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
dtfs_kdir=${DTFS_KDIR:-}
dtfs_out=${DTFS_KERNEL_OUTPUT_DIR:-}
while [[ $# -gt 0 ]]; do
  case "$1" in
    --kdir) dtfs_kdir=$2; shift 2;;
    --output) dtfs_out=$2; shift 2;;
    *) echo 'usage: build.sh [--kdir KERNEL_HEADERS] [--output NEW_OUTPUT_DIRECTORY]' >&2; exit 2;;
  esac
done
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
  dtfs_out=$(mktemp -d "$HOME/.cache/dtfs-kernel-builds/srv.XXXXXXXX")
else
  [[ ! -e "$dtfs_out" ]] || { echo 'output directory exists; preserving previous build evidence' >&2; exit 1; }
  mkdir -p "$dtfs_out"
fi
dtfs_out=$(realpath "$dtfs_out")
[[ "$dtfs_out" != "$dtfs_source" && "$dtfs_out" != "$dtfs_source/"* ]] || { echo 'build outputs must be outside kernel source' >&2; exit 1; }
for file in dtfs_srv_core.c dtfs_srv_file.c dtfs_srv_proto.c dtfs_srv_chunk.c dtfs_srv_tree.c dtfs_srv_clone.c dtfs_srv_control.c dtfs_srv_cache.c dtfs_srv_usage.c dtfs_srv_snapshot.c dtfs_srv_export.c dtfs_srv_state.c dtfs_srv_slot.c dtfs_srv_arbiter.c dtfs_srv.h dtfs_srv_chunk.h dtfs_srv_tree.h dtfs_srv_clone.h dtfs_srv_control.h dtfs_srv_abi.h dtfs_srv_cache.h dtfs_srv_usage.h dtfs_srv_snapshot.h dtfs_srv_export.h dtfs_srv_state.h dtfs_srv_arbiter.h dtfs_wire_bounds.h dtf1_proto.h Makefile Kbuild; do
  cp "$dtfs_source/$file" "$dtfs_out/$file" 2>/dev/null || cp "$dtfs_source/../$file" "$dtfs_out/$file"
done
[[ -f "$dtfs_out/dtfs_srv_core.c" && -f "$dtfs_out/Kbuild" ]] || { echo 'kernel implementation sources are missing' >&2; exit 1; }
export KBUILD_BUILD_USER=dtfs KBUILD_BUILD_HOST=builder
if ! make -C "$dtfs_kdir" M="$dtfs_out" CC="$dtfs_cc" HOSTCC="$dtfs_cc" \
  KCFLAGS="-ffile-prefix-map=$dtfs_out=. -fmacro-prefix-map=$dtfs_out=." -j "$dtfs_jobs" W=1 modules > "$dtfs_out/build.log" 2>&1; then
  tail -35 "$dtfs_out/build.log" >&2
  printf 'static compilation failed; preserved log: %s\n' "$dtfs_out/build.log" >&2
  exit 1
fi
[[ -s "$dtfs_out/dtfs_srv.ko" ]] || { echo 'kbuild did not produce dtfs_srv.ko' >&2; exit 1; }
dtfs_vermagic=$(modinfo -F vermagic "$dtfs_out/dtfs_srv.ko" 2>/dev/null || tr '\0' '\n' < "$dtfs_out/dtfs_srv.ko" | grep -m1 '^vermagic=' | sed 's/^vermagic=//' || true)
[[ -z "$dtfs_vermagic" || "$dtfs_vermagic" = "$dtfs_krel "* ]] || { echo "module vermagic does not match target kernel $dtfs_krel" >&2; exit 1; }
python3 - "$dtfs_out" "$dtfs_kdir" "$dtfs_cc" "${dtfs_vermagic:-unknown}" "$dtfs_krel" <<'PY'
import hashlib,json,platform,subprocess,sys,time
from pathlib import Path
out,kdir,cc,vermagic,krel=map(str,sys.argv[1:])
def digest(path):
 with open(path,'rb') as stream:return hashlib.file_digest(stream,'sha256').hexdigest()
record={'created_unix':int(time.time()),'host':platform.node(),'host_kernel':platform.release(),'target_kernel':krel,'compiler':subprocess.check_output([cc,'--version'],text=True).splitlines()[0],'module_sha256':digest(Path(out)/'dtfs_srv.ko'),'vermagic':vermagic,'module_symvers_sha256':digest(Path(kdir)/'Module.symvers'),'source_files':{p.name:digest(p) for p in Path(out).glob('*') if p.name in ('dtfs_srv_core.c','dtfs_srv_file.c','dtfs_srv_proto.c','dtfs_srv_chunk.c','dtfs_srv_tree.c','dtfs_srv_clone.c','dtfs_srv_control.c','dtfs_srv_usage.c','dtfs_srv_cache.c','dtfs_srv_snapshot.c','dtfs_srv_export.c','dtfs_srv_state.c','dtfs_srv_slot.c','dtfs_srv_arbiter.c','dtfs_srv.h','dtfs_srv_chunk.h','dtfs_srv_tree.h','dtfs_srv_clone.h','dtfs_srv_control.h','dtfs_srv_abi.h','dtfs_srv_usage.h','dtfs_srv_cache.h','dtfs_srv_snapshot.h','dtfs_srv_export.h','dtfs_srv_state.h','dtfs_srv_slot.h','dtfs_srv_arbiter.h','dtfs_wire_bounds.h','dtf1_proto.h','Makefile','Kbuild')},'validation':'static compilation only','loaded':False,'mounted':False}
with (Path(out)/'build-receipt.json').open('x') as stream:json.dump(record,stream,indent=2);stream.write('\n')
PY
printf '%s\n' "$dtfs_out/dtfs_srv.ko"
