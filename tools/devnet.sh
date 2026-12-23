#!/usr/bin/env bash
# A private Cardano network on this machine for the opt-in chain tests of `spo`:
# two cardano-node block producers in the Conway era and an Ogmios, all real, in
# containers. It is nobody's public network: it starts at block 0 every time, its
# keys are throw-away, and nothing in it is reachable from another machine.
#
#   tools/devnet.sh up   STATE_DIR     # make it (or start it again); prints the variables
#   tools/devnet.sh env  STATE_DIR     # print the variables the tests read
#   tools/devnet.sh down STATE_DIR     # stop it and delete its state
#   tools/devnet.sh partition STATE_DIR   # cut the two producers apart
#   tools/devnet.sh heal STATE_DIR        # and join them: one side rolls back
#   tools/devnet.sh cli  STATE_DIR ARGS... # cardano-cli against node 1; STATE_DIR is /state
#
#   tools/devnet.sh tip  STATE_DIR [node1.sock|node2.sock]
#
#   eval "$(tools/devnet.sh up /tmp/devnet)"
#
# STATE_DIR must be on a local file system, and short: a UNIX socket path has a
# limit of about 100 bytes.
#
# DEVNET_IMAGE      node, cardano-cli and Ogmios in one image (Docker Hub, by the
#                   authors of Ogmios). The default is pinned by digest.
# DEVNET_NODE_IMAGE, DEVNET_OGMIOS_IMAGE  another image for one of the two
# DEVNET_NAME       prefix of the containers and their network (default spo-devnet): a
#                   second network needs another one, and another port
# DEVNET_PORT       loopback port of Ogmios (default 41337)
# DEVNET_SLOT       slot length in seconds (default 1, as the public networks; an offline
#                   computer of `spo` reckons only with whole seconds)
# DEVNET_EPOCH      slots in an epoch (default 90, which is the least)
# DEVNET_K          blocks a rollback can reach (default 10). `spo` gives a transaction
#                   100000 slots, and a script is evaluated only if the network can
#                   foresee that (3k/f slots): 20000 for the guardrails tests. With
#                   it no rewards are paid, for epochs are then too short.
# DEVNET_CPUS       CPU limit of each container (default 0.75)
#
# The network magic is 2, that of preview, because `spo` knows three networks by
# name and the workspaces of the tests say "preview". The genesis is another one,
# so the two networks cannot be joined.
set -euo pipefail

pinned=cardanosolutions/cardano-node-ogmios:v7.0.0_11.0.1@sha256:4f5f5cd36634a0c52d40514621f8362a549dbae5e00e589a36628f63adf248e8
image=${DEVNET_IMAGE:-$pinned}
node_image=${DEVNET_NODE_IMAGE:-$image}
ogmios_image=${DEVNET_OGMIOS_IMAGE:-$image}
port=${DEVNET_PORT:-41337}
slot=${DEVNET_SLOT:-1}
epoch=${DEVNET_EPOCH:-90}
cpus=${DEVNET_CPUS:-0.75}
magic=2
k=${DEVNET_K:-10}
name=${DEVNET_NAME:-spo-devnet}
net=$name-net

die() { echo "devnet: $*" >&2; exit 2; }
say() { echo "devnet: $*" >&2; }

cmd=${1:-}
state=${2:-}
case $cmd in up | down | env | partition | heal | cli | tip) ;; *) sed -n '2,42s/^# \{0,1\}//p' "$0" >&2; exit 2 ;; esac
[ -n "$state" ] || die "name the state directory"
shift 2
command -v docker >/dev/null || die "docker is not installed"

inside() { # a command in the node image, with the state at /state
  docker run --rm --network none --user "$(id -u):$(id -g)" -e HOME=/tmp -v "$state:/state" -w /state --entrypoint /bin/bash "$node_image" -c "$@"
}

stop() {
  docker rm -f "$name-ogmios" "$name-node1" "$name-node2" >/dev/null 2>&1 || true
}

empty_state() { find "$state" -mindepth 1 -delete; }

if [ "$cmd" = down ]; then
  stop
  docker network rm "$net" >/dev/null 2>&1 || true
  if [ -e "$state/devnet.state" ]; then # only a directory this script made
    rm -rf -- "$state"
  fi
  say "stopped"
  exit 0
fi

mkdir -p "$state"
state=$(CDPATH='' cd -- "$state" && pwd)
[ ${#state} -le 80 ] || die "$state is too long for a UNIX socket path"

running() { [ "$(docker inspect -f '{{.State.Running}}' "$1" 2>/dev/null)" = true ]; }

cli() { docker exec -e CARDANO_NODE_SOCKET_PATH=/state/node1.sock -e CARDANO_NODE_NETWORK_ID=$magic -w /state "$name-node1" cardano-cli "$@"; }

print_env() {
  cat <<EOF
export SPO_TEST_NODE_SOCKET=$state/node1.sock
export SPO_TEST_OGMIOS_URL=http://127.0.0.1:$(cat "$state/port")
export SPO_TEST_NETWORK_MAGIC=$magic
export SPO_TEST_FAUCET_SKEY=$state/faucet.skey
export SPO_TEST_SHELLEY_GENESIS=$state/genesis/shelley-genesis.json
export SPO_TEST_BYRON_GENESIS=$state/genesis/byron-genesis.json
export SPO_TEST_DEVNET_STATE=$state
EOF
}

genesis() {
  say "making the genesis"
  [ -z "$(ls -A "$state")" ] || die "$state is not empty and holds no devnet"
  : >"$state/devnet.state"
  echo "$port" >"$state/port"
  start=$(date -u -d '+8 seconds' +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -v+8S +%Y-%m-%dT%H:%M:%SZ)
  inside "set -e
    cardano-cli conway genesis create-testnet-data --testnet-magic $magic --pools 2 --stake-delegators 2 \
      --total-supply 30000000000000000 --delegated-supply 20000000000000000 --utxo-keys 1 --drep-keys 1 --committee-keys 1 \
      --start-time $start --out-dir genesis
    cd genesis
    # The constitution has a guardrails script, as those of the public networks do.
    # This one always succeeds.
    echo '{\"type\":\"PlutusScriptV3\",\"description\":\"always succeeds\",\"cborHex\":\"46450101002499\"}' >../guardrails.plutus
    guard=\$(cardano-cli conway transaction policyid --script-file ../guardrails.plutus)
    # The fees, deposits and sizes of the public networks; short epochs. The supply
    # is above what was handed out, so that there are reserves to pay rewards from.
    jq '.securityParam=$k | .activeSlotsCoeff=0.5 | .slotLength=$slot | .epochLength=$epoch | .updateQuorum=1 | .maxKESEvolutions=62
      | .maxLovelaceSupply=45000000000000000
      | .protocolParams += {protocolVersion:{major:10,minor:0}, decentralisationParam:0, minFeeA:44, minFeeB:155381,
          keyDeposit:2000000, poolDeposit:500000000, minPoolCost:170000000, nOpt:10, a0:0.3, rho:0.003, tau:0.2,
          maxTxSize:16384, maxBlockBodySize:90112}' shelley-genesis.json >s && mv s shelley-genesis.json
    jq --arg guard \"\$guard\" '.govActionLifetime=6 | .govActionDeposit=100000000000 | .dRepDeposit=500000000 | .dRepActivity=100
      | .minFeeRefScriptCostPerByte=15 | .committeeMinSize=0
      | .constitution={anchor:{url:\"ipfs://devnet\",dataHash:(\"ab\"*32)},script:\$guard}' conway-genesis.json >s && mv s conway-genesis.json
    cp /config/genesis/alonzo.json alonzo-genesis.json
    chmod -R u+w . && chmod 600 pools-keys/*/*.skey
    cp utxo-keys/utxo1/utxo.skey ../faucet.skey
    cp utxo-keys/utxo1/utxo.vkey ../faucet.vkey

    # The image's own configuration, for this genesis and quiet.
    hash() { cardano-cli hash genesis-file --genesis \"\$1\"; }
    dijkstra='{}'
    [ ! -e dijkstra-genesis.json ] || dijkstra=\"{\\\"DijkstraGenesisFile\\\":\\\"genesis/dijkstra-genesis.json\\\",\\\"DijkstraGenesisHash\\\":\\\"\$(hash dijkstra-genesis.json)\\\"}\"
    jq --argjson d \"\$dijkstra\" \
      --arg b \"\$(cardano-cli byron genesis print-genesis-hash --genesis-json byron-genesis.json)\" \
      --arg s \"\$(hash shelley-genesis.json)\" --arg a \"\$(hash alonzo-genesis.json)\" --arg c \"\$(hash conway-genesis.json)\" \
      'del(.CheckpointsFile,.CheckpointsFileHash,.PeerSnapshotFile,.PeerSnapshotFileHash,.hasEKG,.hasPrometheus)
      | . + {ByronGenesisFile:\"genesis/byron-genesis.json\",ShelleyGenesisFile:\"genesis/shelley-genesis.json\",
             AlonzoGenesisFile:\"genesis/alonzo-genesis.json\",ConwayGenesisFile:\"genesis/conway-genesis.json\",
             ByronGenesisHash:\$b,ShelleyGenesisHash:\$s,AlonzoGenesisHash:\$a,ConwayGenesisHash:\$c,
             RequiresNetworkMagic:\"RequiresMagic\",PeerSharing:false,ConsensusMode:\"PraosMode\",
             TestShelleyHardForkAtEpoch:0,TestAllegraHardForkAtEpoch:0,TestMaryHardForkAtEpoch:0,TestAlonzoHardForkAtEpoch:0,
             TestBabbageHardForkAtEpoch:0,TestConwayHardForkAtEpoch:0,
             \"LastKnownBlockVersion-Major\":10,ExperimentalHardForksEnabled:false,ExperimentalProtocolsEnabled:false} + \$d' \
      /config/cardano-node/config.json >../config.json"
  for i in 1 2; do
    cat >"$state/topology$i.json" <<EOF
{"localRoots":[{"accessPoints":[{"address":"$name-node$((3 - i))","port":3001}],"advertise":false,"trustable":true,"valency":1}],
 "publicRoots":[],"useLedgerAfterSlot":-1,"bootstrapPeers":null}
EOF
  done
  touch "$state/genesis.done"
}

start_node() {
  local n=$1 box=$name-node$1 pool=/state/genesis/pools-keys/pool$1
  running "$box" && return
  docker rm -f "$box" >/dev/null 2>&1 || true
  docker run -d --name "$box" --no-healthcheck --log-opt max-size=5m --network "$net" --cpus "$cpus" --user "$(id -u):$(id -g)" -e HOME=/tmp -v "$state:/state" -w /state \
    --entrypoint cardano-node "$node_image" run --config config.json --topology "topology$n.json" \
    --database-path "/state/db$n" --socket-path "/state/node$n.sock" --host-addr 0.0.0.0 --port 3001 \
    --shelley-kes-key "$pool/kes.skey" --shelley-vrf-key "$pool/vrf.skey" --shelley-operational-certificate "$pool/opcert.cert" \
    +RTS -N1 -A16m -RTS >/dev/null
}

start_ogmios() {
  running "$name-ogmios" && return
  docker rm -f "$name-ogmios" >/dev/null 2>&1 || true
  docker run -d --name "$name-ogmios" --log-opt max-size=5m --network "$net" --cpus "$cpus" --user "$(id -u):$(id -g)" -e HOME=/tmp -v "$state:/state" -w /state \
    -p "127.0.0.1:$(cat "$state/port"):1337" --entrypoint ogmios "$ogmios_image" \
    --node-socket /state/node1.sock --node-config config.json --host 0.0.0.0 --port 1337 --log-level Warning >/dev/null
}

block() { cli query tip 2>/dev/null | sed -n 's/.*"block": \([0-9]*\).*/\1/p'; }

grows() { # node 1 makes blocks, or takes those of node 2
  local first='' b
  for _ in $(seq 1 "$1"); do
    b=$(block) || b=
    if [ -n "$b" ]; then
      [ -n "$first" ] || first=$b
      [ "$b" -lt 2 ] || [ "$b" -le "$first" ] || return 0
    fi
    running "$name-node1" || { docker logs --tail 20 "$name-node1" >&2; die "node 1 stopped"; }
    sleep 1
  done
  return 1
}

tip_of() { cli query tip --socket-path "/state/$1" 2>/dev/null | sed -n 's/.*"hash": "\([0-9a-f]*\)".*/\1/p'; }

agree() { # the producers have found each other: until then each makes a chain of
  # its own, and a transaction in a block of the shorter one is lost
  local same=0 a
  for _ in $(seq 1 60); do
    a=$(tip_of node1.sock) || a=
    if [ -n "$a" ] && [ "$a" = "$(tip_of node2.sock)" ]; then same=$((same + 1)); else same=0; fi
    [ "$same" -lt 5 ] || return 0
    sleep 1
  done
  return 1
}

start_nodes() {
  docker network inspect "$net" >/dev/null 2>&1 || docker network create "$net" >/dev/null
  start_node 1
  start_node 2
  say "waiting for blocks"
}

case $cmd in
up)
  old=1
  if [ ! -e "$state/genesis.done" ]; then
    old=
    [ ! -e "$state/devnet.state" ] || { stop; empty_state; } # an "up" that was interrupted
    genesis
  fi
  start_nodes
  if [ -n "$old" ] && ! grows 40; then
    # A chain that made no block for 60 slots (3k/f) cannot go on: nobody knows
    # the leaders of the slots after them.
    say "the network was stopped for too long to go on; a new one takes its place"
    stop
    empty_state
    genesis
    start_nodes
    old=
  fi
  [ -n "$old" ] || grows 90 || { docker logs --tail 20 "$name-node1" >&2; die "no block was made"; }
  agree || die "the two producers do not follow one chain"
  start_ogmios
  for _ in $(seq 1 60); do
    curl -fsS --noproxy '*' -o /dev/null "http://127.0.0.1:$(cat "$state/port")/health" 2>/dev/null && { print_env; exit 0; }
    running "$name-ogmios" || break
    sleep 1
  done
  docker logs --tail 20 "$name-ogmios" >&2
  die "Ogmios does not answer"
  ;;
env)
  [ -e "$state/genesis.done" ] || die "$state holds no devnet: tools/devnet.sh up $state"
  print_env
  ;;
partition) docker network disconnect "$net" "$name-node2" ;;
heal) docker network connect "$net" "$name-node2" ;;
cli) cli "$@" ;;
tip) docker run --rm --network none --user "$(id -u):$(id -g)" -v "$state:/state" --entrypoint cardano-cli "$node_image" query tip --testnet-magic $magic --socket-path "/state/${1:-node1.sock}" ;;
esac
