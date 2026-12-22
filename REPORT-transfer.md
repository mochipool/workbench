status: final
commit: f88cc31 (branch claude/w-transfer, contains 77a1ecce, not 48b2f55)

transfer: done

DONE
1. Witness files travel in the transfer file (#77 item 7): `spo offline witness add|list|sign|import`, for a pool registration and for a transaction of `--collect`. They are ordinary attachments ending in `.witness`, as upstream's attach / 05c / 05d store them. Signing goes through the unchanged poolops.SignWitnessFile and terminal review, so the script warnings of W1 stay. Import binds body id, collection id, type, whole transaction, slot and key hash to what is stored here.
2. Bounds of the transfer file, checked before anything is decoded: 64 MiB, depth 1000, 64 sections, entries and entry size per section (SPO-Xparty-SEC-585). Upstream has no bounds.
3. Spec IF-580, IF-581, SEC-581, SEC-582, INV-583, SEC-585; register row TRF-1; reference, how-to, journeys page, tutorial (first-collaboration), task-coverage, fuzzing.md. go.mod unchanged. HANDOVER.md deleted.

TESTS
- f88cc31: `go test -count=1 ./...` exit 0, 135 packages ok, 0 failed. Spec coverage 0 errors. gofmt and vet of cmd/spo clean.
- 280a09b (differs from f88cc31 only in one test file): go build, darwin/arm64 build, go vet ./..., archtest with plainlayout, releasetags, linkcheck: all pass. The full run there had ONE failure, my own journey: it relied on the clock moving a slot between two builds, which the test speed-up removed. Fixed with a different body; then 15 of 15 runs pass.
- Skipped in the run on 280a09b: 98 tests or subtests, mostly test/parity (needs cardano-cli, cardano-signer and the upstream scripts), some cmd/spo TestProcs*, and others for a real tool or for root. I did not look into each. So interchange with the real upstream scripts was NOT run.
- Fuzz, 45 s each, -parallel 1, no findings: FuzzCheckLimits 188k, FuzzCarriedWitness 279k, FuzzParseBundle 708k executions.
- The journey runs: registration signed by a cold key and a co-owner, delegation by a stake key on the fake Ledger, hostile cases, two submissions to the chain stand-in.

CHANGES TO KNOW
- app/poolops/witness_ops.go and adapters/cli/poolwitness.go: no line changed. No forbidden file touched.
- test/hardware/fakehw/main.go: the stand-in typed every address key as a payment key; a path with role 2 now gives the stake types. I wrote this from knowledge of cardano-hw-cli, not checked against the real tool.
- Of two requests for the same signature each is refused; the spec text said all but the first, and now says what the code does.
- The work is not split into clean commits: the wip commit is still in the history.

TRAP FOR OTHERS
- Under -trimpath the tests that use newDevice skip silently (cmd/spo/hardware_e2e_test.go, buildFakeHW: runtime.GOROOT() is empty). An "ok" for hardware tests from the old machine's `gt` wrapper proves nothing.

NOT DONE / LIMITS
- No journey with a pool COLD key on a hardware wallet through the transfer file; the hardware case is a stake key.
- preview and preprod share a network id, so `sign` cannot tell their requests apart (TRF-1).
- Which address is spent is not shown to the signer of a file (WP7, existing).
- Only a real Ledger or Keystone can confirm what the device shows.

SETTLES: #77 item 7; the "no size cap" finding of docs/development/fuzzing.md.
