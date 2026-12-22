status: final
commit: 43000de (branch claude/w-transfer, contains the feature tip b1f3d66 and claude/w-review6 at 564bb3d)

transfer: follow-up WP7 done

- The wiring was already there: claude/w-review6 passes `inputs: env.OwnUtxos` in adapters/cli/offline_witness.go too, so this work changes no production code beyond the merges.
- New test, TestOfflineWitnessSignSaysWhoseMoneyIsSpent (cmd/spo/offline_witness_e2e_test.go), through the real command:
  - online: the review says how much is spent and at which address, by the signer's own provider (the Koios stand-in), and not "NOT resolved";
  - offline: "NOT resolved in full (no chain provider of your own was asked)", and no claim about what is spent.
- The online case spends the coordinator's money. "Your own" and "your shared wallet" are covered by review6's unit test of the same approver, not through this command.
- Merge conflict: only the generated spec/domain/use-cases.md, regenerated.

Tests on 43000de: `go test -count=1 ./...` exit 0, 141 packages ok, 0 failed. Build, darwin/arm64 build, vet, plainlayout archtest, releasetags pass; spec coverage 0 errors; 0 broken links.
Tests that need outside tools (test/parity and others) skip here, as before. No live provider was asked.
