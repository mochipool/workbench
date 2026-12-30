#!/usr/bin/env bash
# A KES agent's key, certified by `spo`, makes blocks: a private network of one producer
# whose KES key exists only in kes-agent. The certificate comes from `spo pool opcert issue
# --kes-vkey-file`, the agent takes it (install-key) and the node makes blocks with it;
# then the key is rotated the same way and the node goes on without a restart.
#
#   tools/kes-agent-check.sh SPO NODE_DIR WORK_DIR
#
# SPO is the program. NODE_DIR is an unpacked cardano-node release archive, 11.2 or later, for Linux (it has
# cardano-node, cardano-cli, kes-agent and kes-agent-control in bin/ and share/preview).
# WORK_DIR must not exist. No Docker and no network beyond the loopback; needs python3, and
# fits in 2 CPUs and 2 GiB. The keys are throw-away.
set -euo pipefail
[ $# -eq 3 ] || { sed -n '2,14s/^# \{0,1\}//p' "$0" >&2; exit 2; }
spo=$(realpath "$1") dist=$(realpath "$2") w=$3
mkdir "$w"; cd "$w"; w=$PWD
PATH=$dist/bin:$PATH
export HOME=$w/home CARDANO_NODE_NETWORK_ID=2 CARDANO_NODE_SOCKET_PATH=$w/node.sock KES_AGENT_CONTROL_PATH=$w/control.sock
mkdir home
pids=()
trap 'rc=$?; [ ${#pids[@]} -eq 0 ] || kill "${pids[@]}" 2>/dev/null || true; [ $rc -eq 0 ] || tail -n 25 "$w"/*.log >&2; exit $rc' EXIT
say() { echo "== $*"; }
die() { echo "FAILED: $*" >&2; exit 1; }

say "genesis"
start=$(($(date +%s) + 20))
cardano-cli conway genesis create-testnet-data --testnet-magic 2 --pools 1 --stake-delegators 1 \
  --total-supply 30000000000000000 --delegated-supply 20000000000000000 --utxo-keys 1 \
  --start-time "$(date -u -d "@$start" +%Y-%m-%dT%H:%M:%SZ)" --out-dir genesis
cp "$dist/share/preview/alonzo-genesis.json" genesis/
python3 -I - "$dist/share/preview/config.json" <<'P'
import json, subprocess, sys
p = "genesis/shelley-genesis.json"
g = json.load(open(p))
g.update(securityParam=10, activeSlotsCoeff=0.5, slotLength=1, epochLength=90, updateQuorum=1, maxKESEvolutions=62, maxLovelaceSupply=45000000000000000)
g["protocolParams"].update(protocolVersion={"major": 10, "minor": 0}, decentralisationParam=0)
json.dump(g, open(p, "w"), indent=1)
run = lambda *a: subprocess.run(["cardano-cli", *a], check=True, capture_output=True, text=True).stdout.strip()
c = json.load(open(sys.argv[1])) # the layout of node 11.2, in sections
s = c["Configuration"]
proto, test = s["Protocol"], s["Testing"]
proto.pop("CheckpointsFile", None), proto.pop("CheckpointsFileHash", None)
s["Consensus"]["ConsensusMode"] = "PraosMode"
s["Network"]["PeerSharing"] = False
s["HermodTracing"]["TraceOptions"][""]["backends"] = ["Stdout HumanFormatUncoloured"]
proto["ByronGenesisFile"] = "genesis/byron-genesis.json"
proto["ByronGenesisHash"] = run("byron", "genesis", "print-genesis-hash", "--genesis-json", proto["ByronGenesisFile"])
for era in ("Shelley", "Alonzo", "Conway"):
    f = proto[era + "GenesisFile"] = f"genesis/{era.lower()}-genesis.json"
    proto[era + "GenesisHash"] = run("hash", "genesis-file", "--genesis", f)
for era in ("Shelley", "Allegra", "Mary", "Alonzo", "Babbage", "Conway"):
    test[f"Test{era}HardForkAtEpoch"] = 0
json.dump(c, open("config.json", "w"), indent=1)
json.dump({"localRoots": [], "publicRoots": [], "useLedgerAfterSlot": -1, "bootstrapPeers": None}, open("topology.json", "w"))
P
pool=genesis/pools-keys/pool1
rm "$pool/kes.skey" "$pool/kes.vkey" "$pool/opcert.cert" # nothing but the agent's key may work

say "a sealed offline workspace with the pool's cold key"
pass() { "$spo" -C "$w/ws" --passphrase-fd 3 "$@" 3<<<'a throw-away passphrase'; }
cold() { pass --cold-passphrase-fd 5 "$@" 5<<<'a throw-away cold passphrase'; } # commands that seal or use the cold key
mkdir up
cp "$pool/cold.skey" up/p.node.skey
cp "$pool/cold.vkey" up/p.node.vkey
cp "$pool/opcert.counter" up/p.node.counter
pass init --network preview --mode offline --yes --recovery-key-fd 4 4> >(cat >/dev/null)
cold workspace import up

say "the agent"
kes-agent run --service-address "$w/service.sock" --control-address "$w/control.sock" \
  --cold-verification-key "$pool/cold.vkey" --genesis-file genesis/shelley-genesis.json --log-target stdout >agent.log 2>&1 &
pids+=($!)
for _ in $(seq 30); do [ -S control.sock ] && break; sleep 1; done

rotate() { # rotate N: the agent makes key N, spo certifies it, the agent takes it
  kes-agent-control gen-staged-key --kes-verification-key-file "kes$1.vkey"
  cold pool opcert issue p --kes-vkey-file "kes$1.vkey" --out "node$1.opcert" --offline \
    --shelley-genesis genesis/shelley-genesis.json --byron-genesis genesis/byron-genesis.json
  kes-agent-control install-key --opcert-file "node$1.opcert"
  sleep 1
  kes-agent-control info | tee "info$1"
  python3 -I - "kes$1.vkey" "node$1.opcert" "info$1" <<'P'
import json, sys
vkey = json.load(open(sys.argv[1]))["cborHex"][4:]
cert = json.load(open(sys.argv[2]))["cborHex"]
info = open(sys.argv[3]).read().split("Installed KES SignKey")
if vkey not in cert: sys.exit("the certificate is for another key")
if len(info) < 2 or vkey not in info[1]: sys.exit("the agent does not hold the key of the certificate")
P
}
tip() { cardano-cli query tip 2>/dev/null | sed -n 's/.*"block": \([0-9]*\).*/\1/p' || true; } # nothing while the node starts
blocks() { # blocks N: the chain grows by N blocks from here
  local from now=
  from=$(tip); from=${from:-0}
  for _ in $(seq 120); do
    now=$(tip)
    [ "${now:-0}" -lt $((from + $1)) ] || { echo "block $from -> $now"; return; }
    sleep 1
  done
  die "the chain does not grow: block $from -> ${now:-none}"
}
counter() { # the certificate number in the chain's state
  cardano-cli conway query protocol-state | python3 -I -c 'import json,sys; print(*json.load(sys.stdin)["oCertCounters"].values())'
}

while [ "$(date +%s)" -le "$start" ]; do sleep 1; done
say "first key"
rotate 1
say "the node, with the agent's socket and no KES key"
cardano-node run --config config.json --topology topology.json --database-path db --socket-path node.sock \
  --host-addr 127.0.0.1 --port 3001 --shelley-vrf-key "$pool/vrf.skey" --shelley-kes-agent-socket "$w/service.sock" \
  --shelley-operational-certificate node1.opcert \
  +RTS -N1 -A16m -RTS >node.log 2>&1 &
pids+=($!)
blocks 5
first=$(counter)
say "second key, the node running"
rotate 2
blocks 10
second=$(counter)
echo "certificate number in the chain: $first, then $second"
[ "$second" -eq $((first + 1)) ] || die "the chain does not show the second certificate"
say "OK: kes-agent took both certificates of spo, and the node made blocks with each"
