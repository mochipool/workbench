status: final
commit: 8e908595ff4a94058e7836b5c08fec469a26d7a5

arch6670: done

Branch `claude/w-arch6670`; the code is at 8e90859 (the commit after it only adds this file). It contains the feature tip e2b34f7, and so 77a1ecc.

Done
- #66: the outbox is `domain/mail.Outbox`, with its repository port `ports/mailport`, adapter `adapters/mailstore` and use cases in `app/mail`. The stored format is unchanged. The golden test runs on files written by the old code; those files were not regenerated.
- #70: holding, wallet proofs and rotation left `app/multisig` for `app/holding`, `app/freshproof` and `app/idrotation`; the audit log is `domain/party` + `ports/partylog`. Debt by archtest: D1 3 edges (arch68's), D2 0, D3 0.
- #67 leftover: only `party.Registry` applies a rotation; `partystore.Registry.Rotate` is deleted.
- #69, my part: the 2 transactions of `mail_box.go` and the 1 of `party_link.go` are use cases; both `cliTransactions` entries are gone. D4 was 8 in 5 files at my change; other workers lower the rest.
- Audit, ADR 0016, ADR 0017, spo-architecture.md and handoff.md updated. HANDOVER.md deleted. go.mod and go.sum unchanged.
- The handed-over drafts needed two compile fixes (a type name in `app/holding`, a record name in the golden test). I also diffed the moved rotation, holding and proof code against the old files: I found moves and renames only, no change of rules.

Tests on 8e90859
- `go test -count=1 ./...`: 138 packages passed, 0 failed. `go vet`, build for linux and darwin/arm64, `gofmt -l`: clean.
- archtest with `plainlayout`, and test/releasetags with the release tags: passed.
- `SPO_PROCS=1 ... -run TestProcs ./cmd/spo`: 7 of 7 passed.
- Spec coverage 0 errors; linkcheck 0 broken.
- `-race`: adapters/cli passed on 8e90859. The other packages of the brief passed on b9c424f, before the last merge, and were not rerun; that merge changed none of the peer, mail or party packages.
- Not run: opt-in tests that need a real service or device (they skip). Docker was not started.

Merging onto 84bafd0, the tip when I finished: I tried it without committing. One conflict, the generated `spec/domain/use-cases.md`: take either side and run `python3 spec/tools/specctl.py index`. In the merged tree `go vet ./...` is clean and archtest and app/multisig pass; the full suite was not run on it.

Decisions
- One deliberate behaviour change (SPO-Xpeerlink-INV-820): without `renew`, a link address that another computer of the workspace stored meanwhile is kept; before, it was overwritten.
- `multisig.OutItem`, `Outbox`, `Handled`, `HoldJob` and others stay as aliases, and `Node` keeps its methods as delegates, so commands and other workers' code did not have to change.
- #70 moved three packages in one commit, not one each as the audit asks: they share intake.go and mail.go.
- Tests changed: fixtures take the outbox repository; the golden test's calls go through the new methods and it sorts runs of `request-voided` events, which the old code wrote in map order. In `partystore_test.go` one assertion is now `party.ErrUnknownParty` where it was `ports.ErrNotFound`, because the mapping was in the deleted method. A fake `Rotate` left `test/hardware/keyref_test.go`.

Limits
- An outbox item still carries collection, slot, cold-key and rotation fields of other contexts (second point of audit step 1). Removing them needs a change of the stored format; the audit says it is open.
- `app/holding`, `app/freshproof`, `app/idrotation` and `adapters/mailstore` have no test files of their own; the multisig, multiparty and cmd/spo tests cover them.
- No register row was needed. Found outside my scope: nothing.
- Only real devices can still confirm: mail and holding between two machines over a real relay.

Issues: #66 and #70 are settled, apart from the limit on item fields above. #67 is closed already and its leftover is done. #69: only my three transactions; it stays open until the other workers' parts are in.
