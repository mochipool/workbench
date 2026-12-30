#!/usr/bin/env bash
# Two operators on two isolated networks, each in a gVisor sandbox of their own, meet over
# the peer link (tools/sandbox.sh has the limits, which hold for all sandboxes together).
#
#   tools/two-networks.sh [READ_ONLY_DIR...]    # the directories are for the Go build
#
#     alice  192.168.1.10 -- router 203.0.113.14 --+
#                                                  +-- internet, with the relay 203.0.113.6
#     bob    192.168.1.10 -- router 203.0.113.18 --+
#
# No sandbox has a network. A cable is a pipe between two of them; routers, addresses and
# the relay are inside gVisor, so nothing of the host's network is used or changed. Both
# homes have the same private addresses, and a router drops what comes in unasked.
#
#   1. they enrol each other by cards and talk
#   2. the relay is stopped while the sessions are open: what still arrives went directly
#   3. bob's router drops all UDP: they talk through the relay
set -euo pipefail
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
box=$here/sandbox.sh out=$here/../.work/two-networks
say() { echo "== $*"; }
die() { echo "FAILED: $*" >&2; exit 1; }
in_() { SANDBOX=$1 "$box" run "$2"; }
wire="python3 '$here/sandbox-wire.py'"
trap 'rc=$?; trap - EXIT; [ $rc -eq 0 ] || tail -n 30 "$out"/*.log >&2 || true; "$box" down; exit $rc' EXIT

"$box" up "$@"
rm -rf "$out"; mkdir -p "$out"
say "build"
"$box" run 'GOMAXPROCS=1 GOGC=40 GOMEMLIMIT=600MiB go build -p 1 -trimpath -tags "$(cat release-tags.txt)" -o /root/spo ./cmd/spo'
for s in internet alice bob; do
  "$box" add $s
  "$box" run 'cat /root/spo' | in_ $s 'cat >/root/spo && chmod +x /root/spo'
done

say "the networks"
SANDBOX_CAP=CAP_NET_ADMIN in_ internet 'ip address add 203.0.113.6/32 dev lo; echo 1 >/proc/sys/net/ipv4/ip_forward'
cable() { # WHO ROUTER PUBLIC
  mkfifo "$out/$1.up" "$out/$1.down"
  SANDBOX_CAP=CAP_NET_ADMIN in_ "$1" "$wire host 192.168.1.10 192.168.1.1" <>"$out/$1.down" 1<>"$out/$1.up" 2>"$out/wire-$1.log" &
  SANDBOX_CAP=CAP_NET_ADMIN in_ internet "$wire router $2 $3 192.168.1.10" <>"$out/$1.up" 1<>"$out/$1.down" 2>"$out/wire-$2.log" &
  for _ in $(seq 50); do grep -q 'wire up' "$out/wire-$1.log" && grep -q 'wire up' "$out/wire-$2.log" && return; sleep 0.2; done
  die "no cable for $1"
}
cable alice home-a 203.0.113.14
cable bob home-b 203.0.113.18
for s in alice bob; do echo "$s: $(in_ $s 'ip -4 -o address show dev eth0; ip route | grep default' | tr -s ' \n' ' ')"; done
in_ bob 'python3 -m http.server 8000 --directory /tmp >/dev/null 2>&1' &
sleep 1
for a in 203.0.113.18 10.77.0.1; do
  ! in_ alice "timeout 5 bash -c 'exec 3<>/dev/tcp/$a/8000' 2>/dev/null" || die "alice reaches bob's network by herself, at $a"
done
in_ bob 'pkill -f http.server' || true
echo "alice cannot open a connection to a server of bob's"

say "the relay"
relay() { in_ internet '/root/spo -C /root/relay relay serve' >>"$out/relay.log" 2>&1 & }
in_ internet 'mkdir -m 700 /root/relay; /root/spo -C /root/relay relay init --host 203.0.113.6 --port 8443' >"$out/relay-init.log"
address=$(grep -o 'spo-relay://[^" ]*' "$out/relay-init.log" | head -1)
relay
for _ in $(seq 50); do grep -q 'The relay is ready' "$out/relay.log" && break; sleep 0.2; done

say "1. two people meet, by cards and four groups"
tm() { # WHO STEP ARGS...: an operator, as tools/ci/two_machines.py plays one
  local me=$1 peer=bob step=$2; shift 2; [ "$me" = alice ] || peer=alice
  in_ "$me" "GITHUB_RUN_ID=${run:-first} python3 '$here/ci/two_machines.py' $step --spo /root/spo --dir /root/tm --me $me --peer $peer $*"
}
for s in alice bob; do tm $s setup "--setting $'[tailcat]\nrelay = \"$address\"'" >"$out/$s-setup.log" 2>&1; done
carry() { in_ "$1" "cat /root/tm/out/$3" | in_ "$2" "mkdir -p /root/tm/peer; cat >/root/tm/peer/$3"; }
for f in alice.card alice.groups; do carry alice bob $f; done
for f in bob.card bob.groups; do carry bob alice $f; done
for s in alice bob; do
  tm $s meet >"$out/$s-meet.log" 2>&1
  in_ $s '/root/spo -C /root/tm/ws --passphrase-fd 3 relay pass /root/tm/out/pass 3</root/tm/passphrase' >"$out/$s-pass.log" 2>&1
  in_ $s 'cat /root/tm/out/pass' | in_ internet "cat >/root/$s.pass; /root/spo -C /root/relay relay allow /root/$s.pass --as $s"
done
sleep 6 # the relay reads its members every few seconds

traffic() { in_ internet "sleep 1; cat /tmp/$1.traffic"; }
heard() { # LOG TEXT SECONDS
  for _ in $(seq "$3"); do grep -qF "$2" "$out/$1" && return; sleep 1; done
  die "$1 lacks: $2"
}
tm alice talk --wait 180 --linger 90 >"$out/alice-1.log" 2>&1 & a=$!
tm bob talk --wait 180 --linger 90 >"$out/bob-1.log" 2>&1 & b=$!
heard alice-1.log 'observed: receipt' 180
heard bob-1.log 'observed: receipt' 180
grep -h 'observed:' "$out/alice-1.log" | sed 's/^/alice: /'
grep -h 'observed:' "$out/bob-1.log" | sed 's/^/bob:   /'

say "2. without the relay, the sessions open"
sleep 5
in_ internet 'pkill -INT -f "relay serve"'
sleep 2
! in_ internet 'pgrep -f "relay serve"' >/dev/null || die "the relay still runs"
in_ alice '/root/spo -C /root/tm/ws --passphrase-fd 3 message bob "while the relay is away" 3</root/tm/passphrase' >"$out/alice-message.log" 2>&1
heard bob-1.log '| while the relay is away' 60
echo "bob has a message that was written after the relay stopped: the way is direct"
wait $a || die "alice, see alice-1.log"; wait $b || die "bob, see bob-1.log"
echo "alice's router:"; traffic home-a | sed 's/^/  /'

say "3. bob's router drops all UDP"
relay
in_ internet 'touch /tmp/home-b.noudp'
sleep 3
before=$(traffic home-b | awk '$1=="in" && $2=="udp" {n+=$4} END {print n+0}')
run=second
tm alice talk --wait 240 --linger 30 >"$out/alice-2.log" 2>&1 & a=$!
tm bob talk --wait 240 --linger 30 >"$out/bob-2.log" 2>&1 & b=$!
wait $a || die "alice, see alice-2.log"; wait $b || die "bob, see bob-2.log"
after=$(traffic home-b | awk '$1=="in" && $2=="udp" {n+=$4} END {print n+0}')
[ "$before" = "$after" ] || die "UDP came through"
grep -h 'OK: messages' "$out/alice-2.log" "$out/bob-2.log"
echo "bob's router:"; traffic home-b | sed 's/^/  /'
say "OK: the two met, talked directly, and through the relay when there was no other way"
