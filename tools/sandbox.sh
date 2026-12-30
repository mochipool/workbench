#!/usr/bin/env bash
# Run a command in gVisor, held by the kernel to 2 CPUs, 2 GiB of memory (no swap) and
# 10 GiB of disk, without a network.
#
#   tools/sandbox.sh up [READ_ONLY_DIR...]   # start it; the directories are shown at their own paths
#   tools/sandbox.sh run 'COMMAND'           # a shell command in it, in this checkout's spo/
#   tools/sandbox.sh add NAME               # another sandbox under the same limits, with 1 GiB of the disk;
#                                           # SANDBOX=NAME makes "run" go there. Each has a network of its own: none
#   tools/sandbox.sh stats                   # what it uses, and its limits
#   tools/sandbox.sh down                    # stop it and delete everything it wrote
#
# gVisor (runsc) and the tools are the flake's package sandbox-env. The CPU and memory limits
# are those of a cgroup v2 group which this script makes under the user's own and removes on
# "down"; without the right to make one it refuses. No root and no container service. The checkout
# is read-only inside; what is written goes to an overlay under .work/. Linux only.
set -euo pipefail
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
work=$repo/.work box=$repo/.work/box
die() { echo "sandbox: $*" >&2; exit 2; }
verb=${1:-}; [ $# -eq 0 ] || shift
case $verb in up | add | run | stats | down) ;; *) sed -n '2,16s/^# \{0,1\}//p' "$0" >&2; exit 2 ;; esac

# The highest cgroup above this process that the user may write to.
dir=/sys/fs/cgroup$(sed -n 's/^0:://p' /proc/self/cgroup) top=
while [[ $dir == /sys/fs/cgroup/* ]]; do
  [ ! -w "$dir/cgroup.procs" ] || top=$dir
  dir=$(dirname "$dir")
done
[ -n "$top" ] || die "no cgroup this user may write to, so no hard limits"
cg=$top/spo-sandbox

limits() { # make the group, and believe only what the kernel says back
  mkdir "$cg" || die "$cg exists: tools/sandbox.sh down"
  trap '[ $? -eq 0 ] || "$0" down >&2' EXIT
  echo "200000 100000" >"$cg/cpu.max"
  echo 2147483648 >"$cg/memory.max"
  echo 0 >"$cg/memory.swap.max"
  echo 1 >"$cg/memory.oom.group"
  echo 4096 >"$cg/pids.max"
  echo 1 >"$cg/cpu.idle" # and it gives way to everything else
  [ "$(cat "$cg/cpu.max" "$cg/memory.max" "$cg/memory.swap.max" | tr '\n' ' ')" = "200000 100000 2147483648 0 " ] ||
    die "the limits were not taken"
}
runsc_() { unshare -Urm "$work/env/bin/runsc" --rootless --root "$box/state" "$@"; }

start() { # NAME DISK READ_ONLY_DIR...: a sandbox, from inside the group
  local name=$1 disk=$2 dir=$box/$1 env; shift 2
  mkdir -p "$box/state" "$dir"/{fs,bundle} "$dir"/root/{bin,usr/bin,etc,tmp,root,proc,dev,nix}
  env=$(readlink -f "$work/env")
  ln -s "$env/bin/bash" "$dir/root/bin/sh"
  ln -s "$env/bin/bash" "$dir/root/bin/bash"
  ln -s "$env/bin/env" "$dir/root/usr/bin/env"
  echo 'root:x:0:0:root:/root:/bin/bash' >"$dir/root/etc/passwd"
  echo '127.0.0.1 localhost' >"$dir/root/etc/hosts"
  "$env/bin/python3" -I - "$dir" "$env" /nix "$repo" "$@" <<'P'
import json, os, sys
box, env, *ro = sys.argv[1:]
lim = lambda n, v: {"type": n, "hard": v, "soft": v}
json.dump({
    "ociVersion": "1.0.0", "hostname": "sandbox",
    "root": {"path": box + "/root", "readonly": False},
    "process": {"user": {"uid": 0, "gid": 0}, "cwd": "/", "args": [env + "/bin/sleep", "infinity"], "env": ["PATH=" + env + "/bin"],
                "noNewPrivileges": True, "rlimits": [lim("RLIMIT_MEMLOCK", 8 << 20), lim("RLIMIT_NOFILE", 65536)]},
    "mounts": [{"destination": "/proc", "type": "proc", "source": "proc"}, {"destination": "/dev", "type": "tmpfs", "source": "tmpfs"}]
        + [{"destination": d, "type": "bind", "source": d, "options": ["rbind", "ro"]} for d in map(os.path.abspath, ro)],
    "linux": {"namespaces": [{"type": t} for t in ("pid", "mount", "ipc", "uts", "network")],
              "resources": {"cpu": {"quota": 200000, "period": 100000}, "memory": {"limit": 2 << 30}}},
}, open(box + "/bundle/config.json", "w"))
P
  runsc_ --network=none --ignore-cgroups --overlay2="root:dir=$dir/fs,size=$disk" run --detach --bundle "$dir/bundle" "$name" \
    >"$dir/run.log" 2>&1 </dev/null || { cat "$dir/run.log" >&2; die "it did not start"; }
}

case $verb in
up)
  limits
  ( # held from here on, the Nix evaluation too; the caller stays outside, to clean up
  echo $BASHPID >"$cg/cgroup.procs"
  mkdir -p "$box"
  if [ ! -e "$work/env/bin/runsc" ]; then # from a copy: Nix cannot read every kind of git checkout
    mkdir "$box/flake"
    tar -C "$repo" --exclude=./.work --exclude=./.git --exclude=./.jj -cf - . | tar -C "$box/flake" -xf -
    nix build --accept-flake-config -o "$work/env" "path:$box/flake#sandbox-env"
  fi
  start spo 7g "$@" # with three of "add" it makes 10 GiB
  # An address that only this sandbox has: the tests of peers want one besides the loopback's.
  runsc_ exec --cap CAP_NET_ADMIN spo "$(readlink -f "$work/env")/bin/ip" address add 10.77.0.1/32 dev lo
  )
  echo "up: 2 CPUs, 2 GiB, 10 GiB"
  ;;
add)
  [ -d "$cg" ] || die "it is not up"
  [ "$(ls -d "$box"/*/bundle | wc -l)" -lt 4 ] || die "three beside the first is the most"
  ( echo $BASHPID >"$cg/cgroup.procs"; start "$1" 1g )
  ;;
run)
  [ -d "$cg" ] || die "it is not up"
  echo $BASHPID >"$cg/cgroup.procs"
  env=$(readlink -f "$work/env")
  vars=()
  for v in "PATH=$env/bin" HOME=/root GOCACHE=/root/gocache GOTOOLCHAIN=local GOFLAGS=-buildvcs=false CGO_ENABLED=0 GOMAXPROCS=2 GOMEMLIMIT=900MiB \
    ${GOMODCACHE:+"GOMODCACHE=$GOMODCACHE"} "GOPROXY=${GOPROXY:-off}" "GONOSUMDB=*"; do vars+=(--env "$v"); done
  runsc_ exec "${vars[@]}" ${SANDBOX_CAP:+--cap "$SANDBOX_CAP"} --cwd "$repo/spo" "${SANDBOX:-spo}" /bin/bash -c "$*"
  ;;
stats)
  [ -d "$cg" ] || die "it is not up"
  for f in cpu.max memory.max memory.swap.max memory.peak memory.events cpu.stat; do echo "$f: $(tr '\n' ' ' <"$cg/$f")"; done
  ;;
down)
  if [ -d "$cg" ]; then
    echo 1 >"$cg/cgroup.kill"
    for _ in $(seq 50); do rmdir "$cg" 2>/dev/null && break; sleep 0.1; done
  fi
  [ ! -d "$box" ] || { chmod -R u+w "$box"; rm -rf -- "$box"; }
  [ ! -d "$cg" ] || die "$cg is still there"
  echo "down"
  ;;
esac
