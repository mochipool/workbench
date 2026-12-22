status: final
describes: 5474ab8 (this file is added on top of it, nothing else)

onebin: done
Branch claude/w-onebin; contains 77a1ecce, NOT the newer 48b2f55 (ticker): not merged or tested with it.
 go.mod/go.sum unchanged. HANDOVER.md deleted.

DONE
- One binary. The helper is `spo node-keys deliver --from DIR --to DIR`, package spo/cmd/spo/nodekeys, run by the
  first statement of main. cmd/spo-node-keys is gone from the build, release script, Nix, docs and tests.
- archtest: only nodekeys imports the plaintext writer (adapters/nodefiles); only cmd/spo/main.go imports nodekeys;
  main is pinned; the helper's module packages are an allow-list; one Getenv in the helper; no go:linkname outside spo/test.
- ADR 0011 amendment "One binary", note in ADR 0016. INV-006 withdrawn, INV-007 amended, INV-620, INV-621, SEC-622,
  SEC-623 (waived: a residual risk) added; register ONE-1, ONE-2.
- On this machine: layout walk test expects node-keys; package count in ADR/spec corrected (release build: 824, not 870).

TESTS (tree 5474ab8, linux/amd64, as root)
- go test -count=1 ./...: 135 packages ok, 0 failed, 23 without tests.
- TestNodeKeysDeliverOnARealRamfs, ...TouchesNoWorkspace, ...RunsBeforeTheCommandTree: passed, not skipped (run -v on db1a46e).
- archtest -tags plainlayout ok; releasetags ok; go vet ok; darwin/arm64 build ok; windows/amd64 stub build ok; gofmt clean.
- coverage 0 errors; linkcheck 0 broken.
- Earlier, before the last merge: build-release.sh --verify for linux/amd64 ONLY, same bytes twice; the dependency
  checks of tools/spo.nix's checkPhase by hand; `nix eval` of spo-unwrapped's drvPath.
- NOT run: any Nix build (so vendorHash is unchanged, not confirmed by a build); build-release for the other 3 targets.
- An earlier full run (db1a46e) had 3 packages "signal: killed" (cmd/spo, sqlitestore, multiparty): I killed their
  processes by mistake while clearing an aborted run. That run is discarded; all three pass in the run above.

RESIDUAL RISK, for the owner to see (ONE-1, SEC-623)
- The initialisation of every library spo links (824 packages; the helper alone 338) runs before main in the process that
  later decrypts the KES/VRF keys. A hostile library of the command tree could wait there. Nothing inside the process closes it.
- "This file has no plaintext writer" can now be checked only on source and build, not on the binary.
- The ADR says "accepted by the owner's direction": the owner required one binary; I have not seen the owner accept
  this specific risk. Embedding the helper and starting it by memfd would close the first point; the ADR says why not.

DECISIONS
- No re-execution via os.Executable: the old helper had no pipe and no caller. It read ciphertext files and the systemd
  credential on another host. Same inputs and checks now.
- `node-keys` after a global flag, or in the TUI, reaches a hidden command that only refuses.
- .github/workflows: no line changed; none named the second binary.

OUTSIDE SCOPE
- Fixed: spo/cmd/spo/parameters.go:1 had no build constraint, which broke the Windows stub build (and so spo-cross in Nix).
- Fixed in docs: ramfs ignores uid=/gid= mount options; the how-to now has a chown.

ONLY A REAL HOST CAN CONFIRM
- The systemd unit in the how-to (PrivateNetwork=yes) is a sketch, never run; also a real credentials directory, TPM, and
  cardano-node reading the files.

ISSUES: #78, first item (single binary) settled, subject to the residual risk above.
