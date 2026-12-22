## Task

Name: `onebin`. Spec id block: 620-639. Register prefix: ONE. General worker rules: `/home/user/ws/WORKER.md` on the old machine (own workspace only; never push, move a bookmark, open a PR or comment on GitHub; `go.mod` unchanged; jj commits ending with the session's attribution trailer; empty change on top; never `go test ./...`, `cmd/spo` tests by name only; `gt` was the shared machine's queue wrapper, plain `go` with `-trimpath` elsewhere; before reporting: `gofmt -l`, `go build ./...`, darwin/arm64 build, vet of touched packages, archtest with and without `-tags plainlayout`, touched packages, specctl index + coverage 0 errors, linkcheck). The report says: what is done and not, commit ids, exact test results, decisions, finds outside scope, what only a real device or host can confirm, which issue items are settled.

Brief, verbatim:

> Project: `spo`, a Cardano stake-pool-operator tool in Go (spo/). The owner's requirement, stated several times, is that the output is a SINGLE binary. Today a release ships two: `spo` and `spo-node-keys` (spo/cmd/spo-node-keys), because ADR 0011 (docs/explanation/adr/0011-key-custody-and-unlock.md; invariants SPO-Xcustody-INV-006 and INV-007, enforced by tests in spo/internal/archtest) requires that `spo` hold no clear-text key writer and that the helper which writes a block producer's keys (KES, VRF, operational certificate — keys a running node must read in the clear) cannot open a workspace. Task (GitHub issue #78, first item): make it one binary without losing what those invariants protect. Read the ADR, the invariants, the tests that enforce them, how `spo-node-keys` is invoked today (who calls it, with what on stdin, what it writes where, with which permissions), and docs/how-to pages that mention it. Then design and build `spo node-keys ...` (or the name that fits the command tree) so that:
> - the code that writes a clear-text key is reachable ONLY from that subcommand's package, and that package cannot import any workspace/store/unlock adapter or use case (an architecture test proves both directions: no other package imports the writer; the writer's package imports nothing that can open a workspace);
> - the subcommand is dispatched BEFORE any configuration, workspace location, environment-driven unlock or session code runs (prove with a test that a process running it never opens, stats or locks a workspace file, never reads the passphrase environment variables, and exits without initialising the rest of the command tree);
> - the main command tree still cannot write a clear-text key: the same guard tests as today, now about packages instead of binaries;
> - what the old helper received over a pipe from `spo` still works when `spo` re-executes itself (`os.Executable`) as `spo node-keys` on the block producer's side of the transfer, with the same input validation;
> - the old binary name is removed from the build, release script (`tools/build-release.sh`), Nix files (tools/spo.nix — keep vendorHash right; go.mod should not change), workflows' artifact lists (.github/workflows — another worker, `ci`, edits the workflows' jobs at the same time: change only the lines that name the second binary and list them in your report), docs and tests.
> Write the ADR 0011 amendment: what the two-binary form protected, what the one-binary form keeps, what it gives up (one process image now contains both code paths: say honestly what an attacker who controls arguments or the environment of `spo` gains, and why the dispatch-first rule answers it), and renumber nothing: amend INV-006/007 text in place if their meaning is kept, or withdraw them and add new ids from your block if the meaning changes. If you conclude that one binary cannot keep the protection, do not weaken it silently: build the strongest one-binary form, and state precisely the residual risk. Tests: the architecture tests, the end-to-end tests of the node-key handover (cmd/spo, find them by name), release tags test (`gt go test -p 1 -count=1 -tags "$(cat release-tags.txt)" ./test/releasetags/`), darwin build. Another worker (`relbin`) edits how a release binary finds its genesis files and `store move`; stay out of that.

Later instruction from the coordinator: hand over to a machine of its own (this file).

## State

Everything is in the one wip commit; nothing was committed before it. All pieces are written:

- `spo/cmd/spo/nodekeys` (the helper, `Main(args) (code, mine)`), `spo/cmd/spo/main.go` (dispatch first), `cmd/spo-node-keys` removed.
- `internal/adapters/cli/nodeexport.go`: hidden stub `node-keys` in the tree that only refuses; tables in `state.go`, `layoutopen.go`.
- `internal/archtest`: `nodehelper_test.go` rewritten; `arch_test.go`, `context_test.go`, `objstore_test.go`, `transport_closure_test.go`, `tunnel_closure_test.go` adapted.
- `spo/cmd/spo/node_keys_process_test.go`: process tests (dispatch, strace, real ramfs as nobody).
- `tools/spo.nix`, `flake.nix` (package `spo-unwrapped` replaces `spo-node-keys`; check `spo-node-keys` removed), `tools/build-release.sh`.
- ADR 0011 amendment "One binary", note in ADR 0016; Xcustody INV-006 withdrawn, INV-007 amended, INV-620, INV-621, SEC-622, SEC-623 (waived in `spec-coverage.toml`) added; Xpeerlink INV-001, Xobjstore INV-002; register ONE-1, ONE-2; docs.

Half done: `TestNodeKeysDeliverOnARealRamfs`. The delivery itself worked and its output checks passed; the trace assertion failed. The fix (below) is written and never compiled or run.

## Next steps

1. Run the owed checks; fix what fails, the ramfs test first.
2. Re-read the ADR amendment against the result. Delete this file.
3. Commit as proper commits, empty change on top, report.

## Decisions and traps

- There never was a pipe or a caller: the old helper read ciphertext files and the systemd credential, on another host than the workspace. So no `os.Executable` re-execution was built; the ADR says so. There are no passphrase environment variables either (descriptors or prompts only).
- `.github/workflows` never named the second binary (it uploads `dist/spo-*`), so no workflow line changed.
- Real residual risk: package initialisation of all of `spo` (870 packages against 339, `go list -deps`) runs before `main`. Embedding the helper and starting it with memfd would close it; rejected in the ADR with reasons.
- `HardenProcess` makes the process non-dumpable, after which a non-root strace cannot read path strings. So strace runs as root and the test child drops to uid 65534 itself (`SPO_MAIN_CHILD=nobody`).
- The ramfs stage must `Chdir` as root and use relative paths: nobody cannot walk the 0700 temp directories.
- The test binary has cgo, so a library's initialisation asks nscd over a Unix socket; the trace check lets AF_UNIX through. The CGO_ENABLED=0 release build opened no socket in a manual trace; it stats `/etc/resolv.conf` and reads its own file.
- `test/cheapkdf` uses `go:linkname`; the archtest rule exempts `test/`.
- Doc bug found and fixed: ramfs ignores `uid=`/`gid=` mount options (checked: root stayed owner), so the how-to now has a `chown`.
- The separate systemd unit in the how-to is a sketch, never run.

## Verification still owed

Passed on the shared machine, before the last edits to the tests' child setup and to comments: `go build ./...`; vet of `cmd/spo`, `internal/archtest`, `internal/adapters/cli`; `./internal/archtest` untagged; `cmd/spo`: `TestNodeExport*`, `TestCLIReference`, `TestReleaseHasNoPlaintextWriter`, `TestNodeKeysRunsBeforeTheCommandTree`, `TestNodeKeysTouchesNoWorkspace`. `./cmd/spo/nodekeys` passed before its `TestMain` was added. linkcheck: 0 broken. Both Nix files parse (`nix-instantiate --parse`).

Not run:
- `go test -count=1 -run 'TestNodeKeys|TestNodeExport|TestCLIReference|TestReleaseHas|TestLayout|TestState|TestTUI' ./cmd/spo` with the fix; the tests that walk the command tree (tables, TUI) against the new stub.
- archtest with `-tags plainlayout`, and again untagged; `./cmd/spo/nodekeys ./internal/adapters/cli ./internal/adapters/nodefiles ./internal/app/nodekeys`.
- `go test -p 1 -count=1 -tags "$(cat release-tags.txt)" ./test/releasetags/`.
- darwin/arm64 build and vet; the Windows stub build of `./cmd/spo`.
- `tools/build-release.sh --verify`; the shell lines of the check phase of `tools/spo.nix` by hand; any Nix build or evaluation.
- `specctl.py index` and `coverage` after the SEC-623 waiver (the last coverage output seen had exactly that one error).
