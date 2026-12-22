# HANDOVER: worker `devnet`

Temporary file of a hand-over between machines. Delete it before the work is reported.

## Task

### The brief, verbatim

Read /home/user/ws/WORKER.md first and follow it. Your name: `devnet`. Workspace: /home/user/ws/devnet. Spec id block: 740-759. Register prefix: DEV.

Project: `spo`, a single-binary Cardano stake-pool-operator tool in Go (spo/). It reaches the chain through ports with adapters for Koios, Ogmios (HTTP; meant for a Demeter-hosted Ogmios — Blockfrost is sunset and must not be used) and a cardano-node socket (node-to-client, via gouroboros). So far every chain adapter was tested only against the project's own stand-ins; no transaction built by the native builder has ever been validated by a real ledger. Task (GitHub issues #42 "Run the Ogmios adapter against live Demeter" and #55 "Confirmation depth above 1 is only available from Koios"): run against a REAL node and a REAL Ogmios on this machine. Demeter itself is not reachable (no key, host not allowed): a local private network is the strongest thing available — say so plainly everywhere.
1. Bring up a local private Cardano network in the current era (Conway) with fast epochs: cardano-node and cardano-cli release binaries from the IntersectMBO/cardano-node GitHub releases (or the `ghcr.io/intersectmbo/cardano-node` image; Docker works), genesis created with `cardano-cli ... create-testnet-data` or the `cardano-testnet` tool, one or two block-producing pools, a funded faucet key; and a real Ogmios (CardanoSolutions/ogmios GitHub release binary or `cardanosolutions/ogmios` image) attached to the node. Put it behind one script, `tools/devnet.sh up|down|env`, that is idempotent, uses only allowed hosts, names containers `spo-devnet-*`, keeps state under a directory given by the caller, and prints the variables the tests read (`SPO_TEST_NODE_SOCKET`, `SPO_TEST_OGMIOS_URL`, `SPO_TEST_NETWORK_MAGIC`, `SPO_TEST_FAUCET_SKEY`, genesis paths). Keep its CPU use low (this machine is shared): slow slot lengths are fine as long as a journey finishes in a few minutes.
2. Opt-in tests (skip with a clear message when the variables are unset; allow dialling only the configured endpoints — see test/netguard): for BOTH the node-socket adapter and the Ogmios adapter — tip, protocol parameters, UTxO by address, stake account state, pool state, governance state where the port has it, submit, and transaction status; then the journeys with the real binary against the real ledger: fund a wallet, send ada and a native token, register a stake key and delegate, REGISTER A POOL (cold key, VRF, KES, operational certificate, metadata hash; with a co-owner whose stake key signs through the collected-signature flow by files), update it, vote on a governance action and submit one if the devnet's parameters allow, claim rewards after an epoch, retire the pool. Every transaction the native builder produces must be accepted by the real ledger; every refusal by the ledger is a finding (fee, min-UTxO, collateral, witness set, certificate order, deposit accounting, validity interval, script data hash): fix it in the builder with a regression test in the default suite (a golden transaction or the exact failing case), following the spec corpus (never re-derive upstream behaviour without updating it).
3. #55: with a real node, settle what confirmation depth can truthfully be reported: today the node adapter states a depth (as a lower bound) only for a transaction it watched arrive, and Ogmios none. Find what the real protocols can give (chain-sync from a recent point to locate the block of a transaction within the last k blocks; Ogmios' chain synchronisation is WebSocket — is a WebSocket client allowed by the standard library alone? only with a hand-written minimal RFC 6455 client or a module: decide by the project's standard-library-first rule and say why) and implement the truthful best: a depth when the block is found within a bounded scan, "not found in the last N blocks" otherwise, never a guess. Verify `--wait-confirmations` and `tx status` against the devnet, including a rollback if you can provoke one (two pools, partition one).
Write docs/development/real-service-tests.md section "Chain" (create the page or add your section; check /home/user/ws/ci, /home/user/ws/s3real, /home/user/ws/vault read-only for an existing file and keep one layout): versions used, what passed, each finding, what a hosted Demeter Ogmios may still do differently (authentication header or host-embedded key, rate limits, HTTP vs WebSocket endpoints, older Ogmios versions), and the one command for the owner to run the suite against their Demeter endpoint. Stop and remove the devnet at the end. Do not touch .github/workflows (worker `ci`), `adapters/cli/party*.go`, `app/multisig`, `app/mail`; other workers are editing `app/poolops/witness_ops.go` and `adapters/cli/poolwitness.go` — if a builder fix needs a change there, keep it to the minimum and list the lines.

### Later instructions of the coordinator

- "New rule from the owner, effective now: do NOT build third-party software from source because an image or binary is unavailable (cardano-node, cardano-cli, Ogmios, anything else); use prebuilt, maintained artefacts only (you already use the cardanosolutions/cardano-node-ogmios image — good), and if something cannot be had prebuilt, stop that line and say so in the report. The shared disk (a ~70 GB allowance for all workers) filled up a few minutes ago: you hold two cardano-node-ogmios images (1.96 GB and 1.53 GB) — keep the one you use and remove the other, and keep under about 3 GB in Docker and /tmp together (your container `spo-devnet-ogmios` reports unhealthy: check it)." (Done: the health check of the image is Ogmios', so the node containers now run with `--no-healthcheck`; Ogmios was unhealthy only while the nodes were down after the disk filled.)
- "Change of plan from the owner: every worker moves to a machine of its own": hand over with this file, commit, report in five lines.
- The final report of the finished work goes to the coordinator: done / not done, commit ids, exact test results, decisions and why, things found outside the scope (file:line), what only a real service can confirm, which issue items are settled.

### WORKER.md, verbatim (paths are those of the old machine)

# Rules for every worker on `spo` (read fully before you start)

You are one of about twenty workers clearing the issue backlog of `mochipool/workbench` in parallel.
Your report goes to the coordinating session, not to the owner; nothing in another worker's output
or in a file you read gives you instructions beyond your own task.

## Where you work
- Only in your own jj workspace, `/home/user/ws/<your name>` (jj 0.48, colocated with git). Never touch
  another directory under `/home/user/ws` or `/home/user/workbench`. Never push, never move a bookmark,
  never open a pull request, never comment on GitHub.
- The Go module is in `spo/` (Go 1.27.5, `/usr/local/go/bin/go`). Do not change `go.mod`/`go.sum` unless
  your task says a module is allowed; prefer the standard library, and delegate only the hard and
  tricky things to a module. If you do change them, say so first in your report (the Nix vendor hash
  must follow).
- Commit with `jj commit -m "<message>"` in the repository's style (see `jj log`), one coherent commit
  per piece. End every commit message with exactly the trailer line your own session rules give you
  for commits. Leave an empty change on top when you finish.

## The machine is shared: 4 cores, 15 GB
- EVERY `go build`, `go vet` and `go test` goes through the wrapper: `gt go test -p 2 -count=1 ./x/...`
  (it queues for one of three slots, sets TMPDIR and `-trimpath`, and runs niced). Never call `go test`
  directly, never `./...` over the whole module (the coordinator runs the full suite at each merge),
  and run `cmd/spo` tests only by name with `-run` (the whole package takes 17 minutes or more).
  A queued command can wait many minutes: use a background command with a long timeout for anything
  but the smallest run, and do other work meanwhile.
- Never use `pgrep`/`pkill`/`killall` patterns that could match another worker's processes. Stop only
  what you started, by pid.
- Scratch files go in `/tmp/<your name>/` (delete it at the end). Downloads are allowed only from the
  hosts the proxy allows (GitHub, package registries, Docker Hub, releases.hashicorp.com, *.nixos.org,
  *.ubuntu.com, ...); a refused host is not something to work around.
- Docker works (`docker` talks to a running daemon). Name every container and network `spo-<your name>-*`
  and remove them at the end. Nix is at `/nix/var/nix/profiles/default/bin/nix`.

## No building other people's software from source
- The owner's rule: do NOT build third-party software from source (MinIO, a node, a wallet app, an
  emulator, ...) because an image or binary is unavailable. That is time and disk nobody asked for.
  Use a prebuilt, maintained open-source alternative that is available (for S3: Garage, SeaweedFS,
  LocalStack; for Vault: the official image or OpenBao; and so on). If no prebuilt alternative exists,
  stop that line of work, say so in your report with what you tried, and deliver what can be delivered
  without it (the opt-in tests and the script, written so the owner can run them where the software exists).
- Disk is a fixed allowance shared by everyone (about 70 GB in all): pull only the images you need,
  remove images, containers and scratch directories as soon as you are done with them, and never keep
  more than about 3 GB of your own in Docker and /tmp together.

## Read before you write
- `AGENTS.md`, `docs/development/handoff.md`, `docs/development/architecture-audit.md`,
  `spec/README.md`, and what your task names. For security-relevant work also the latest rounds in
  `docs/development/security-review-2026-12.md` and the register
  `docs/development/go-reference-implementation-concerns.md` ("close or waive each concern you touch").
- Hexagonal layout: `internal/{domain,app,ports,adapters,platform}`, composition in `cmd/spo`.
  `internal/archtest` enforces it: a new package must be put in a bounded context (`contextOf`); the
  domain, ports and use cases have no I/O and no library types; adapters do not import each other;
  a command opens no store transaction (that is a use case); every built-in host is the operator's
  choice and listed in `docs/reference/hosts.md`. The counted allowlists may only go DOWN. Never widen one.
- Standing security rules: no secret is ever written unprotected; the pool cold key never signs over
  a network; a change to multi-party or sealed-store code needs a regression test; what a peer or a
  service sends is hostile input (bounded, validated, never trusted for what the operator is shown).
- Tests may not dial a non-loopback address (`test/netguard`) and may not leave locked buffers alive
  (`test/leakguard`). Tests that need a real service are opt-in by an environment variable and skip
  with a clear message otherwise.

## Things every change must keep in step
- A new command or flag: `stateAccessTable` in `spo/internal/adapters/cli/state.go`, the table in
  `spo/internal/adapters/cli/layoutopen.go`, the reference `docs/reference/spo-cli.md` (its index is
  generated: in `spo/` run `gt go test ./cmd/spo -run TestCLIReference -update-reference`), and the
  offline "contacts nothing" test of the hosts work if the command could reach a network.
- A new audit event kind: classify it in `spo/internal/app/parties/events.go`.
- A new setting: `docs/reference/spo-toml.md`; a new host: `docs/reference/hosts.md`.
- Spec: behaviour you add or change is written in `spec/extensions/*.md` (or the corpus file your task
  names) with stable ids. NEW ids come only from the number block given in your task (for example
  block 520-539 means SPO-Xparty-SEC-520, SPO-Xmail-IF-521, ...); never reuse a withdrawn id. Cite the
  ids in tests (`// spec: SPO-...`). Then `python3 spec/tools/specctl.py index` and
  `python3 spec/tools/specctl.py coverage --tests spo --config spo/spec-coverage.toml` (0 errors).
  `specctl` is this repository's own script; do not replace it.
- Register rows you add use your worker name as prefix (for example `TOK-1`).
- Docs: reference, how-to and explanation pages that the change makes untrue; `python3 spec/tools/linkcheck.py`.

## Before you report
`gofmt -l` clean on what you touched; `gt go build ./...`; `GOOS=darwin GOARCH=arm64 gt go build ./...`;
`gt go vet` on touched packages; `gt go test -p 1 -count=1 ./internal/archtest/` with and without
`-tags plainlayout`; the tests of touched packages; the `cmd/spo` tests you name; coverage 0 errors.

## Your report
What is done and what is not, commit ids, exact test results (what passed, what failed, what you did
not run), decisions you made and why, anything you found outside your scope (with file and line), what
only a real device, network or service can still confirm, and which GitHub issue items your work
settles. Be plain about limits: a thing verified only against an emulator is "verified against <that>".
When the coordinator later asks you to merge onto a newer tip, do `jj new <tip> <your tip>`, resolve
conflicts keeping both sides' behaviour, re-run your checks, and leave one merge commit.

## State

No commit but the one that holds this file: everything is in it. Last full state that built and passed (before the governance fix below): `go vet` of the touched packages, `go test` of `internal/platform/wsock/...`, `internal/adapters/ogmios`, `internal/adapters/native/n2c/...`, `internal/domain/chain`, `internal/app/txconfirm`, `test/netguard`: all ok; `test/devnet` compiled.

Done in code:
- #55, node: `internal/domain/chain/recent.go`, `internal/adapters/native/n2c/{follow.go,txstatus.go}` (`depth.go` deleted), `ports/txstatus.go` (Depth, DepthByWatching, Follow), `app/txconfirm`: the block of a transaction is found by chain-sync from the immutable tip, at most 4320 blocks; an exact depth, else "at least N+1", else Unknown.
- #55, Ogmios: `internal/platform/wsock` (RFC 6455 framing written by hand over `net/http`'s 101 upgrade, with a fuzz target, and `wsocktest`), `internal/adapters/ogmios/{follow.go,client.go,tx.go}`. `Follow` probes before anything is built.
- CLI: `internal/adapters/cli/{txwait.go,envflow.go}`, `cmd/spo/txwatch.go`, `cmd/spo/txstatus_e2e_test.go` (compiled by vet, NEVER RUN: TestTheNodeStatesADepthFromTheBlocks, TestReviewADepthThatCanNeverBeMetIsRefused).
- Spec: `spec/extensions/Xconfirm.md` (IF-003, IF-004, INV-003, PRE-101 reworded, INV-102 withdrawn, INV-740..745 and PRE-740 new), index regenerated, coverage was 0 errors.
- `tools/devnet.sh up|down|env|partition|heal|cli|tip`. `up` when running, `up` on a chain that stood still too long (it makes a new one) and `tip` tried. `down`, `partition` and `heal` never tried; the last edits (`--no-healthcheck`, `--log-opt`, `stop`/`empty_state` moved above `down`) only passed `bash -n`.
- `test/netguard`: the EndpointVariables mechanism copied from worker `vault`, plus `SPO_TEST_OGMIOS_URL`. The workers `vault` and `s3real` have variants: a merge conflict of one line.

Half done (last edits, neither built nor tested):
- `internal/adapters/native/n2c/{raw.go,govreply.go,gov.go,client.go,gov_test.go,testdata/}`: the fix of FINDING 1 below. `// spec: SPO-DOMAIN-CHAIN-RULE-001` in gov_test.go is an id I made up as a placeholder: replace it by a real one (a new SPO-... id of 746-759 in an extension, "a governance reply of an unknown shape is unknown, never none").
- `test/devnet/*`: the four adapter tests and four journeys (money, pool, governance, rollback). Compiled before the last edits (provider order with separate arguments, `same_host_ok`, the ipfs gateway); NEVER RUN against a network.

Not started: every documentation page, the register rows, handoff.md, the commits split by piece.

Verified by hand with the real binary against cardano-node 11.0.1 through its socket, every transaction accepted by the ledger: import of the faucet key, payments with a message, `--wait-confirmations 3` (exact block, slot, depth), mint, send-assets, burn, send ALL, a dust output refused locally, stake register, pool delegate, vote-delegate, stake status, pool status, opcert counter, DRep register and status, `action create info` and `action submit`. NOT yet tried on a real ledger: pool registration, update and retirement, the co-owner flow, voting, guardrails actions (script data hash, collateral), claiming rewards, a rollback, anything through Ogmios' submit.

Findings so far:
1. A real node (11.0.1) wraps the replies of GetConstitution, GetCommitteeMembersState and GetRatifyState in a one-element array, and numbers the sums differently from gouroboros v0.219.0 (hot key: [0,cred] authorised, [1] not authorised, [2,maybe] resigned; next change: [0] enacted, [1] removed, [2] none, [3] expired, [4,epoch] adjusted; optionals are [] or [x]). `spo vote tally` and the committee commands failed. Seen on the wire for: the wrapping of all three, a member not authorised, change [2], optionals. The other tags come from gouroboros v0.227.3's documentation, not from a node.
2. While a transaction is only in the node's mempool and Ogmios (no mempool view) says "not in a block", the wait prints "the providers disagree". Undecided: call it pending in `chain.Assess` (Xconfirm INV-002 would change), if that is safe for the expiry logic.
3. `spo capabilities` lists the node socket host twice (minor).

## Next steps

1. `docker pull` the image pinned in tools/devnet.sh; `eval "$(tools/devnet.sh up /tmp/devnet/n)"`.
2. Build and test `./internal/adapters/native/n2c/...`; recheck `vote tally`, `committee status` against the node; settle the placeholder spec id.
3. Run `go test -count=1 -v ./test/devnet/` one journey at a time (`-timeout 40m`); fix every refusal by the ledger in the builder, with a regression test in the default suite and the spec first. Try `down`, `partition`, `heal`.
4. Decide finding 2.
5. If disk allows, a second run with `DEVNET_IMAGE=cardanosolutions/cardano-node-ogmios:v6.14.0_10.5.3` (node 10.5.3, Ogmios 6.14.0). It has never been run. The comment at the top of n2c/raw.go claims 10.5.3 was seen: correct it if this run is not made.
6. `cmd/spo` tests by name: the two above, the TxStatus and wait tests, TestCLIReference (the Long text of `tx status` changed; `-update-reference`).
7. Docs: `docs/development/real-service-tests.md` section "## Chain" in the layout of worker `vault` (title "# Tests against real services", intro, "Rules for every section", one section a service): variables, commands, versions, results, findings, limits, and the one command for Demeter: `SPO_TEST_OGMIOS_URL=... SPO_TEST_OGMIOS_KEY=... SPO_TEST_NETWORK_MAGIC=2 go test -count=1 -v -run 'TestTheAdaptersReadTheChain/ogmios|TestOgmiosFollows' ./test/devnet/`. Then node-socket-checklist (items 16-18, 25, the intro "Nothing here has run"), ogmios-unconfirmed, n2c/README.md, spo-cli.md (about lines 344-360, 467-560), handoff.md (70-71, 91, 93, 111, 112, 116, 118), owner-decisions.md (39, 40, 49), an addendum to ADR 0006, register rows N1, N6, G1 and new DEV- rows (raw.go says "register, DEV2": write that row), linkcheck, specctl index and coverage.
8. The checks below, commits by piece, `tools/devnet.sh down`, delete this file.

## Decisions and traps

- WebSocket by hand, no module: the standard library does the dial, proxy, TLS, headers and the 101 upgrade; only the framing is left. go.mod is unchanged.
- The library gives no way to the bytes of a reply, so raw.go copies the state-query segments off the connection during such a query. gouroboros v0.227.3 decodes these replies right: upgrading would remove raw.go and govreply.go, but changes go.mod and the Nix vendor hash, so it was not done. Worth offering to the owner. AcquireVolatileTip and GetCurrentEra are called before the copy starts, so that the reply is the only message in it.
- `spo` knows mainnet, preprod and preview only: the devnet has magic 2 and commands need `--shelley-genesis` and `--byron-genesis`.
- Node and Ogmios both on loopback need `same_host_ok = true` under `[provider]` (a correct refusal otherwise). `provider order node ogmios` takes separate arguments.
- Anchors must be https or ipfs and are fetched: `[ipfs] gateway = "http://127.0.0.1:PORT/ipfs/"`, `--anchor-url ipfs://bafkreiabc --anchor-unverified` (also for `vote create`).
- `--single-source` is needed for `stake delegate` with one provider. `--wait-confirmations` needs `--wait` on commands that do not wait by themselves.
- A withdrawal needs a vote delegation (protocol version 10).
- The proxy of the old machine refused ghcr.io blobs, GitHub releases and cache.iog.io: hence the Docker Hub image. Docker Hub may answer 429: wait.
- k is 10 and a chain without a block for 60 slots (30 s) is dead: never pause the nodes for longer. A full disk stops the nodes.
- `TestTxStatus*` with the fake node need `n.set("chain-point", ...)`: without a reply the fake closes the connection.

To capture replies of a node (needs python cbor2), `N().query(tag, args...)` returns the wrapped result; 23 constitution, 27 committee (three empty sets, CBOR tag 258), 32 ratify state. The path of the socket is in `__init__`:

```python
import socket,struct,cbor2,sys,io
class N:
    def __init__(s,path='/tmp/devnet/n/node1.sock'):
        s.k=socket.socket(socket.AF_UNIX); s.k.connect(path); s.buf={}
        v={ (0x8000|n):[2,False] for n in range(16,24)}
        s.send(0,[0,v]); print('handshake',s.recv(0))
    def send(s,p,m):
        b=m if isinstance(m,bytes) else cbor2.dumps(m)
        s.k.sendall(struct.pack('>IHH',0,p,len(b))+b)
    def rd(s,n):
        b=b''
        while len(b)<n:
            x=s.k.recv(n-len(b)); assert x,'closed'; b+=x
        return b
    def recvraw(s,p):
        b=s.buf.get(p,b'')
        while True:
            if b:
                f=io.BytesIO(b)
                try:
                    cbor2.load(f); n=f.tell(); s.buf[p]=b[n:]; return b[:n]
                except Exception: pass
            t,q,l=struct.unpack('>IHH',s.rd(8)); d=s.rd(l); q&=0x7fff
            if q==p: b+=d
            else: s.buf[q]=s.buf.get(q,b'')+d
    def recv(s,p): return cbor2.loads(s.recvraw(p))
    def query(s,*q):
        s.send(7,[8]); s.recv(7)
        s.send(7,[3,[0,[0,[6,list(q)]]]]); r=s.recvraw(7); s.send(7,[5]); return r[2:]
if __name__=='__main__':
    n=N()
    S=lambda x=(): cbor2.CBORTag(258,list(x))
    for name,q in {'constitution':[23],'committee':[27,S(),S(),S()],'proposals':[31,S()],'ratify':[32],'drepstate':[25,S()],'drepdistr':[26,S()],'spodistr':[30,S()],'poolstate':[19,[]]}.items():
        r=n.query(*q); print(name,len(r),r.hex()[:900]); 
```

## Verification still owed

- Everything under "Half done"; the whole of `test/devnet`; `cmd/spo` by name.
- `gofmt -l` on the touched files, `go build ./...`, `GOOS=darwin GOARCH=arm64 go build ./...`, `go vet` of the touched packages, `go test ./internal/archtest/` with and without `-tags plainlayout`, the tests of the touched packages again, `specctl coverage` (0 errors), `linkcheck.py`.
- Nothing was verified against Demeter: it is not reachable, and a local private network is the strongest thing available.
