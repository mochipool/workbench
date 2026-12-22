#!/usr/bin/env bash
# netlab.sh: a small internet of Linux network namespaces on one machine, for the
# tests of peer-to-peer mail between networks (SPO_NETLAB=1, spo/cmd/spo/netlab_e2e_test.go).
#
#   netlab.sh up                         build it (as root; refuses if one is there)
#   netlab.sh down                       remove what up and the commands below made
#   netlab.sh exec HOST CMD [ARG...]     run a command on a host (or router)
#   netlab.sh move HOST ROUTER           plug the host into another router's LAN
#   netlab.sh unplug HOST                pull its cable
#   netlab.sh udp ROUTER on|off          let UDP through, or drop all of it
#   netlab.sh slow ROUTER MS LOSS        MS ms each way and LOSS % lost on its uplink
#   netlab.sh fast ROUTER                the plain uplink again
#   netlab.sh cut ROUTER on|off          drop everything on its uplink, or stop that
#   netlab.sh traffic HOST               "DADDR PROTO BYTES" of what the host sent
#   netlab.sh strays                     "WHERE DADDR PROTO DPORT" of each packet to an address
#                                        outside the lab; nothing: there was none
#   netlab.sh foreign                    the same, to a private address of another LAN
#
#   203.0.113.0/24 is the public net, routed by "inet"; whatever else is sent dies there.
#
#     relay     public address         dave     public address
#     alice --- home-a (NAT, ports kept)              192.168.1.0/24
#     bob   --- home-b (NAT, ports kept)              192.168.1.0/24, the same as alice's
#     carol --- office (NAT, a random port for each destination)  192.168.3.0/24
#     erin  --- hotel  (NAT, all UDP dropped)         192.168.4.0/24
#               cafe   (NAT, ports kept; empty: somewhere to move to)  10.77.0.0/24
#
# Every router drops what comes in unasked. There is no IPv6. Everything is in namespaces
# whose names begin with spo-netns-, their files in /etc/netns and /run/spo-netns.
# Needs ip, nft, python3 (slow) and a kernel with veth, bridge, NAT and TUN.
set -Eeuo pipefail

P=spo-netns-
STATE=/run/spo-netns
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
NODES="relay dave home-a home-b office hotel cafe" # those with a public address
ROUTERS="home-a home-b office hotel cafe"
HOSTS="alice bob carol erin"

die() { echo "netlab: $*" >&2; exit 1; }
x() { ip netns exec "$P$1" "${@:2}"; }
has() { [[ " $1 " == *" $2 "* ]]; }

num() { # NODE: its number in the public net
  local i=1 n
  for n in $NODES; do [[ $n == "$1" ]] && { echo $i; return; }; i=$((i + 1)); done
  die "no public node $1"
}
public() { echo "203.0.113.$(($(num "$1") * 4 + 2))"; }
gateway() { echo "203.0.113.$(($(num "$1") * 4 + 1))"; }
lan() {
  case $1 in
    home-a | home-b) echo 192.168.1 ;; office) echo 192.168.3 ;; hotel) echo 192.168.4 ;; cafe) echo 10.77.0 ;; *) die "no router $1" ;;
  esac
}
hostpart() { case $1 in alice | bob) echo 10 ;; carol) echo 12 ;; erin) echo 13 ;; *) die "no host behind a router is called $1" ;; esac }

node() { # a namespace without IPv6, whose name server is outside the lab, so that a look-up shows
  ip netns add "$P$1"
  mkdir -p "/etc/netns/$P$1"
  echo "nameserver 198.51.100.53" >"/etc/netns/$P$1/resolv.conf"
  if [[ -e /proc/sys/net/ipv6 ]]; then x "$1" sysctl -qw net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1; fi
  x "$1" sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
  x "$1" ip link set lo up
}

# watch NODE HOOK: note every packet to an address that is not of the lab, and count what goes where
watch() {
  x "$1" nft -f - <<NFT
table ip watch {
  set lab { type ipv4_addr; flags interval; elements = { 127.0.0.0/8, 203.0.113.0/24, 192.168.1.0/24, 192.168.3.0/24, 192.168.4.0/24, 10.77.0.0/24 }; }
  set strays { type ipv4_addr . inet_proto . inet_service; flags dynamic; size 4096; }
  set foreign { type ipv4_addr . inet_proto . inet_service; flags dynamic; size 4096; }
  set sent { type ipv4_addr . inet_proto; flags dynamic; size 4096; counter; }
  chain c {
    type filter hook $2 priority -300; policy accept;
    ip daddr != @lab ip protocol { tcp, udp } add @strays { ip daddr . ip protocol . th dport }
    ip daddr != @lab ip protocol != { tcp, udp } add @strays { ip daddr . ip protocol . 0 }
    update @sent { ip daddr . ip protocol }
  }
}
NFT
}

uplink() { # NODE: its public address on a cable to inet
  local g a; g=$(gateway "$1") a=$(public "$1")
  ip -n "${P}inet" link add "to-$1" type veth peer name wan netns "$P$1"
  ip -n "${P}inet" addr add "$g/30" dev "to-$1"
  ip -n "${P}inet" link set "to-$1" up
  ip -n "$P$1" addr add "$a/30" dev wan
  ip -n "$P$1" link set wan up
  ip -n "$P$1" route replace default via "$g" src "$a"
}

router() {
  local how="" l; l=$(lan "$1")
  [[ $1 == office ]] && how=" random,fully-random"
  ip -n "$P$1" link add lan type bridge
  ip -n "$P$1" addr add "$l.1/24" dev lan
  ip -n "$P$1" link set lan up
  x "$1" sysctl -qw net.ipv4.ip_forward=1
  x "$1" nft -f - <<NFT
table ip nat {
  chain post {
    type nat hook postrouting priority 100;
    oifname != "lan" ip saddr $l.0/24 masquerade$how
  }
}
table ip fw {
  chain special {
  }
  chain in {
    type filter hook input priority 0; policy drop;
    iifname { "lan", "lo" } accept
    ct state established,related accept
  }
  chain through {
    type filter hook forward priority 0; policy drop;
    jump special
    iifname "lan" ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } drop
    iifname "lan" accept
    ct state established,related accept
  }
}
NFT
  watch "$1" prerouting
  x "$1" nft add rule ip watch c iifname '"lan"' ip daddr '{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 }' ip daddr != "$l.0/24" ip protocol '{ tcp, udp }' add @foreign '{ ip daddr . ip protocol . th dport }'
}

plug() { # HOST ROUTER
  local l a; l=$(lan "$2"); a=$l.$(hostpart "$1")
  ip -n "$P$2" link add "h-$1" type veth peer name eth0 netns "$P$1"
  ip -n "$P$2" link set "h-$1" master lan up
  ip -n "$P$1" addr add "$a/24" dev eth0
  ip -n "$P$1" link set eth0 up
  ip -n "$P$1" route replace default via "$l.1"
}

unplug() { ip -n "$P$1" link del eth0 2>/dev/null || true; }

toggle() { # ROUTER noudp|cut yes|no
  local r=$1 what=$2 on=$3 rule=counter
  has "$ROUTERS" "$r" || die "no router $r"
  [[ $what == noudp ]] && rule="meta l4proto udp counter"
  x "$r" nft -f - <<NFT
table ip fw {
  chain $what {
  }
}
flush chain ip fw $what
NFT
  [[ $on == yes ]] && x "$r" nft add rule ip fw "$what" $rule drop
  x "$r" nft list chain ip fw special | grep -q "jump $what" || x "$r" nft add rule ip fw special jump "$what"
}

unwire() { # ROUTER
  local pid=""
  [[ -e /run/spo-netns/wire-$1.pid ]] && pid=$(<"/run/spo-netns/wire-$1.pid")
  [[ -n $pid ]] || return 0
  # only the process we started, not another that got its number
  if tr '\0' ' ' <"/proc/$pid/cmdline" 2>/dev/null | grep -q "netlab-wire.py $P"; then
    kill "$pid" 2>/dev/null || true
    while kill -0 "$pid" 2>/dev/null; do sleep 0.05; done
  fi
  : >"/run/spo-netns/wire-$1.pid"
}

cmd=${1:-}; shift || true
[[ $cmd == "" || $cmd == -h || $cmd == --help ]] && { sed -n '2,/^set -/{/^set -/d;s/^# \{0,1\}//;p}' "$0"; exit 0; }
[[ $(id -u) == 0 ]] || die "needs root"
if [[ $cmd != up && $cmd != down ]]; then [[ -d $STATE ]] || die "there is no lab: run netlab.sh up"; fi

case $cmd in
  up)
    command -v ip >/dev/null && command -v nft >/dev/null || die "needs ip (iproute2) and nft (nftables)"
    mkdir "$STATE" 2>/dev/null || die "a lab is there already: netlab.sh down removes it"
    trap '"$0" down' ERR
    node inet
    x inet sysctl -qw net.ipv4.ip_forward=1
    watch inet prerouting
    for n in $NODES; do node "$n"; uplink "$n"; done
    for h in relay dave; do watch $h output; done
    for r in $ROUTERS; do router "$r"; done
    for h in $HOSTS; do node "$h"; watch "$h" output; done
    toggle hotel noudp yes
    plug alice home-a; plug bob home-b; plug carol office; plug erin hotel
    ;;
  down)
    for r in $ROUTERS; do
      unwire "$r"
      rm -f "/run/spo-netns/wire-${r:?}.pid" "/run/spo-netns/wire-${r:?}.log"
    done
    for n in inet $NODES $HOSTS; do
      if [[ -e /run/netns/$P$n ]]; then ip netns del "$P$n"; fi
      rm -f "/etc/netns/spo-netns-${n:?}/resolv.conf"
      rmdir "/etc/netns/spo-netns-${n:?}" 2>/dev/null || true
    done
    rmdir /etc/netns 2>/dev/null || true # only when it is empty
    rmdir /run/spo-netns 2>/dev/null || true
    ;;
  exec)
    h=${1:?a host}; shift
    has "$NODES $HOSTS inet" "$h" || die "no host $h"
    exec ip netns exec "$P$h" "$@"
    ;;
  move) has "$HOSTS" "$1" || die "no movable host $1"; unplug "$1"; plug "$1" "$2" ;;
  unplug) has "$HOSTS" "$1" || die "no movable host $1"; unplug "$1" ;;
  udp) case $2 in on) toggle "$1" noudp no ;; off) toggle "$1" noudp yes ;; *) die "on or off" ;; esac ;;
  cut) case $2 in on) toggle "$1" cut yes ;; off) toggle "$1" cut no ;; *) die "on or off" ;; esac ;;
  slow)
    has "$ROUTERS" "$1" || die "no router $1"
    unwire "$1"
    a=$(public "$1")
    python3 "$HERE/netlab-wire.py" "${P}inet" "w-$1" "$P$1" wire "$2" "$3" </dev/null >/dev/null 2>"$STATE/wire-$1.log" &
    echo $! >"$STATE/wire-$1.pid"
    for _ in $(seq 100); do ip -n "$P$1" link show wire >/dev/null 2>&1 && ip -n "${P}inet" link show "w-$1" >/dev/null 2>&1 && break; sleep 0.05; done
    ip -n "$P$1" addr add "$a/32" dev wire
    ip -n "$P$1" link set wire mtu 1500 up
    ip -n "${P}inet" link set "w-$1" mtu 1500 up
    ip -n "${P}inet" route replace "$a/32" dev "w-$1"
    ip -n "$P$1" route replace default dev wire src "$a"
    ;;
  fast)
    has "$ROUTERS" "$1" || die "no router $1"
    unwire "$1" # its two interfaces, and the route over them, end with it
    ip -n "$P$1" route replace default via "$(gateway "$1")" src "$(public "$1")"
    ;;
  traffic) x "$1" nft list set ip watch sent | python3 -c '
import re, sys
for a, p, n in re.findall(r"([0-9.]+) \. (\w+) counter packets \d+ bytes (\d+)", sys.stdin.read()): print(a, p, n)' ;;
  strays | foreign)
    for n in inet $NODES $HOSTS; do
      [[ $cmd == foreign ]] && ! has "$ROUTERS" "$n" && continue
      x "$n" nft -nn list set ip watch "$cmd" | WHERE=$n python3 -c '
import os, re, sys
for a, p, d in re.findall(r"([0-9.]+) \. (\w+) \. (\d+)", sys.stdin.read()): print(os.environ["WHERE"], a, p, d)'
    done
    ;;
  *) die "unknown command $cmd" ;;
esac
