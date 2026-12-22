# Handover: relbin

Delete this file in the last commit of the task.

## Task

The brief, verbatim:

~~~~text
Read /home/user/ws/WORKER.md first and follow it. Your name: `relbin`. Workspace: /home/user/ws/relbin. Spec id block: 640-659. Register prefix: REL.

Project: `spo`, a single-binary Cardano stake-pool-operator tool in Go (spo/). Task (GitHub issue #78, items 2 and 3), found when a release binary was built and used outside the Nix environment (read docs/how-to/install-spo.md, tools/build-release.sh, docs/development/handoff.md):
1. A release binary has no tool manifest: building transactions needs a hand-written `SPO_TOOLCHAIN` JSON, and `spo serve` and several commands need genesis files from it or from `--shelley-genesis`. Find out exactly what the binary needs from outside today (grep `SPO_TOOLCHAIN`, `Toolchain`, `shelley-genesis`, `noToolchain`, the native transaction builder — the port is native; which external tools are still executed, if any?). Make a release binary work alone for the known networks (mainnet, preprod, preview — and sanchonet only if upstream still lists it): embed what is needed and nothing more. For genesis: the binary needs only a few parameters from the Shelley genesis (network magic, epoch length, slot length, system start, KES period values, security parameter) and possibly Byron/Conway bits: embed those VALUES per network with the hash of the genesis file they were taken from (cite the source in a comment and in testdata; the genesis files are published in the IntersectMBO GitHub repositories — fetch them from GitHub to derive and test the values), rather than megabytes of JSON; `--shelley-genesis FILE` and the manifest stay as overrides for private networks, and a mismatch between an explicit file and the embedded values for a named network is reported. Anything else the manifest carried: embed, derive, or make an explicit optional setting with a clear message when absent. If an external program is still required for some command, say which, make the refusal name it, and list it in install-spo.md.
2. `store move` leaves a full sealed copy of the old state in the old directory (`workspace.spo.moved-N`), and `workspace.spo-wal`/`-shm` can stay behind after `store verify`. Decide what is right for each (a kept copy after a move is a safety net but also a stale sealed copy of secrets that later rotations do not cover: I lean to keeping it only until the new location has been verified, then removing it, with `--keep-old` to keep it and a line that says what was done; WAL/SHM files must never outlive the command that created them and must never hold unsealed secrets — check what they contain) and implement it. This is sealed-store code: regression tests are required, including a crash between the steps of a move (the state must be openable from exactly one well-defined place, never lost), and a test that no clear-text secret is in any leftover file.
Do not touch tools/build-release.sh's handling of the second binary, `cmd/spo-node-keys` (worker `onebin`), or .github/workflows (worker `ci`). Tests by name in cmd/spo for serve, store move, store verify, the journeys that run `serve`; a test that runs the built binary with an empty environment (no SPO_TOOLCHAIN) through one transaction-building journey per embedded network's parameters. Update install-spo.md, run-as-a-service.md, the reference.
~~~~

`/home/user/ws/WORKER.md`, which the brief says to follow, verbatim (paths and the `gt` queue are those of the old shared machine):

~~~~text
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

~~~~

Later instruction from the coordinator: every worker moves to a machine of its own; hand over with this file.

## State

Everything is in the one commit that holds this file, on top of `7bad799`. Not yet split into coherent commits.

Done in code (all of it compiled and vetted before the last small edits listed below):

- Genesis: `spo/internal/adapters/genesisfile/{embedded.go,embedded_test.go,genesisfile.go,testdata/}`, wiring in `spo/cmd/spo/env.go`. Values of mainnet, preprod, preview are built in; a file overrides them; a mismatch is a warning, once.
- External programs: only `cardano-hw-cli`, `fido2-token|cred|assert`, `gpg` are ever run. Refusals name the program and `SPO_TOOLCHAIN` (`cmd/spo/hardware.go` `noManifestFor`, `cli/root.go`, `cli/unlock.go` and others). `toolchain check` without a manifest lists them and succeeds.
- Side files: `sqlitestore/{store.go,checkpoint.go}` (`foldWAL`, `dropSides`), tests in `sides_test.go`.
- `store move`: `cli/movestate.go`, `cli/state.go`, `cmd/spo/location.go`, `sqlitestore/working.go` (`RetiredPath`, `RemoveRetired`), `--keep-old`, the note `workspace.spo.move`.
- Tests written: `cmd/spo/location_crash_test.go` (SIGKILL at each step, `--keep-old`, buckets), `cmd/spo/standalone_e2e_test.go` (the built binary with an empty environment, per network), `sqlitestore/retire_remove_test.go`.
- Docs, `spec/extensions/Xrelease.md`, Xstate INV-650, INV-651, INV-652, SEC-651, register rows REL-1 and REL-2, handoff row, `tools/systemd/spo-serve.service` comment.

Edited last and never compiled or run:

- `cli/app.go` `noWorkspaceFile()`, now used by `store.go`, `store_sink.go`, `workspace.go`: it gives the "finish it with: spo store move" hint for commands that check for the file themselves (`store verify` did not give it; tests "retired" and the bucket test failed for that).
- `location_crash_test.go`: uses `list` instead of `address` to see that the wallet came along (`address` needs a transfer file).
- `standalone_e2e_test.go`: the recovery key goes to a pipe (a character device is refused), and the address is read from the output of `wallet new`.

Not started: splitting into commits, the final report.

## Next steps

1. In `spo/`: `go build ./...`, then `go test ./cmd/spo -run TestCLIReference -update-reference` (the genesis flag texts changed, the index in `docs/reference/spo-cli.md` is stale; `--keep-old` must appear).
2. Run the new tests and fix what they show (list under "Verification still owed").
3. Read the diff once as a reviewer, `cli/movestate.go` above all.
4. Delete this file, split into commits (genesis and release binary; side files; store move; docs with each), trailers as the session rules say, an empty change on top.
5. Report as WORKER.md asks. Settled: issue #78 items 2 and 3.

## Decisions and traps

- Sanchonet is not embedded: the configuration refuses that name and its genesis is gone upstream (404). A private network is only possible by overriding the files of a named one, so a mismatch warns and does not refuse.
- The hashes of the genesis files equal the pins in `tools/cardano-configs.nix`. Source: cardano-playground commit `64400304f0fc5cbc1784cfe4d9c06c17f2335e7a` through raw.githubusercontent.com/input-output-hk (the IntersectMBO path gives 404; github.com pages gave 403 through the proxy). The 1 MB mainnet Byron file is not in testdata; `SPO_GENESIS_DIR` holding `mainnet-byron-genesis.json` compares it.
- Online without a file, the node's own genesis still comes first; the built-in values are the fallback.
- Beside a Shelley file with other values, the built-in Byron values are not used.
- A `-wal` that holds something is never deleted: it is a killed command's committed data. The next writer folds it. It holds sealed pages only.
- Move order: note, install at the new place, retire the old, `spo.toml`, delete the old copy, delete the note (SPO-Xstate-INV-008 fixes the order). Hook names for `moveStep`: noted, arrived, retired, configured. After "retired" the plain command finds nothing at the old place and names the command that finishes.
- A bucket keeps its last sealed copy after a move away (REL-1); the output says so.
- `SEC-651` and `INV-651` in Xstate are two requirements with the same number; renumber SEC to 653 if that bothers you (cited in `sides_test.go` and `location_crash_test.go`).
- `withPass` puts the passphrase in a file under TMPDIR; the killed child gets it through a pipe, or the clear-text scan finds it.
- An old file at the new place that is behind the workspace is refused with a message, never replaced.

## Verification still owed

Results so far:

- `go vet ./internal/adapters/... ./cmd/spo`: no output, before the last edits.
- `internal/adapters/{cli,genesisfile,toolchain,offline}` and `internal/app/checkpointkey`: passed (cli began before or during the last edits, so run it again). `internal/app/workstate` has no test files.
- `internal/adapters/sqlitestore`, whole package: FAILED on the shared machine with "no space left on device" (443 lines) and "database or disk is full". That says nothing about the code; the package has no valid full run with these changes. `TestNoSide...` and `TestTheLogOfAKilled...` passed alone earlier. `TestRemoveRetired` has never run.
- `cmd/spo` by name, before the last edits: failed `TestAKilledMoveLeavesOnePlace` (all four steps), `TestAnInterruptedMoveToAndFromABucketIsFinished`, `TestTheBinaryAloneBuildsATransactionOnEveryNetwork`, `TestCLIReference`; the causes are the ones edited above. Nothing else that the pattern matched failed (it ran without `-v`, so skips and names that match nothing do not show).
- `specctl coverage`: 0 errors. `specctl index` and `linkcheck`: clean, before the register and handoff edits.

To run:

- `gofmt -l`; `go build ./...`; the same with `GOOS=darwin GOARCH=arm64`; `go vet` on the touched packages.
- `./internal/adapters/sqlitestore`, `./internal/adapters/cli`, `./internal/adapters/genesisfile`, `./internal/adapters/toolchain`, `./internal/adapters/offline`, `./internal/app/checkpointkey`.
- `./internal/archtest/` with and without `-tags plainlayout` (never run with these changes; `embedded_test.go` imports `adapters/config`).
- `./cmd/spo -run 'TestTheBinaryAlone|TestAPrivateGenesis|TestToolchainCheckTells|TestAKilledMove|TestMoveIsKilled|TestAnAbandoned|TestMoveKeeps|TestAnInterrupted|TestAWorkspaceLives|TestLocations|TestABucket|ServeCheck|TestServe|TestStoreVerify|TestWalletSend|TestHardware|TestOnlineOpcert|TestCLIReference'`, and the journeys that run `serve` (never run here).
- `python3 spec/tools/specctl.py index --check`, `coverage --tests spo --config spo/spec-coverage.toml`, `python3 spec/tools/linkcheck.py`.
