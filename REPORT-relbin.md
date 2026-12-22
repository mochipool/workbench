status: final
commit: d3179b8 (the report itself is the commit after it)

relbin: done

Branch `claude/w-relbin`, tip d3179b8 plus this file. Contains 77a1ecce. Not 48b2f55 (ticker), which arrived
while I was finishing. HANDOVER.md is removed. Settles issue #78 items 2 and 3.

Done
- Release binary alone: the values of the mainnet, preprod and preview genesis files are built in, with their
  hashes. Files (`--shelley-genesis`, `--byron-genesis`, manifest) override; a mismatch is a warning, once.
- External programs still run: cardano-hw-cli, fido2-token/-cred/-assert, gpg. Refusals name the program and
  SPO_TOOLCHAIN; `toolchain check` works without a manifest; listed in install-spo.md.
- `-wal`/`-shm` end with the command that made them. A log a killed writer left is kept; the next writer folds it.
- `store move` deletes the old copy once the new one is verified and spo.toml names it; `--keep-old` keeps it.
  An interrupted move is finished by the same command (note `workspace.spo.move`, no secrets).
- Spec Xrelease (new), Xstate INV-650..652 and SEC-651; register REL-1, REL-2; reference and how-to pages.

Results
- Full suite, `-count=1`, on ecfa191, split in 16 parts run 4 at a time (not one `go test ./...`): 157 packages
  besides cmd/spo: 133 ok, 23 without tests, 1 FAILED (sqlitestore, TestR6RestoreWindowLeavesOldWALBesideNewDB).
  cmd/spo: 336 passed, 0 failed, 12 skipped.
- The failure was from this branch: the test made its leftover log by closing a writer beside a reader, and a
  closing writer now folds. d3179b8 lets the test leave a killed writer's log. It changes that test file only.
- On d3179b8: sqlitestore, archtest and ./test/... all ok. The other packages were not run again.
- archtest with plainlayout ok, releasetags with the release tags ok, darwin/arm64 build ok (on ecfa191).
  gofmt and vet clean; coverage 0 errors; specctl index and linkcheck clean.
- Skipped in cmd/spo: 7 TestProcs* (SPO_PROCS=1 not set); 1 needs gpg from a manifest; 3 need ssh-keygen, which
  this machine lacks; TestMoveIsKilled is only the child process of the crash test.

Decisions
- Sanchonet is not embedded: the configuration refuses the name and upstream has dropped its files.
- A genesis mismatch warns, it does not refuse: a private network can only borrow a public network's name.
- A bucket keeps its last sealed copy after a move away; the output says so (REL-1).
- An older copy already at the new place is refused with a message, never replaced.
- The branch keeps the handover's one large "wip(relbin)" commit. I had split it into three, but the force-push
  that needs was refused by my session's permissions, so I added ordinary commits on top. Squash or split at will.

Outside my scope
- That R6 test does not pin the check it seems to guard: with `clearDestSides(dest)` at sqlitestore/backup.go:422
  disabled it still passes, on 77a1ecce as well. Worth a test that reaches that line.

Not confirmed
- hardware wallets, security keys and gpg through a real manifest; a move to a real S3 service (a stand-in was
  used); a run on macOS (built only); a published release file (the test builds the binary itself).

go.mod and go.sum are unchanged by this work.
