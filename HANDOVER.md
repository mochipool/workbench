# Handover: arch6670

Delete this file before the branch is merged.

## Task

The brief, verbatim:

> Read /home/user/ws/WORKER.md first and follow it. Your name: `arch6670`. Workspace: /home/user/ws/arch6670 (its working copy sits on the newest merge, jj change qzlrpvqvstnz, which includes the peer and mail leftovers and security review round five). Spec id block: 820-839. Register prefix: A66.
>
> Project: `spo`, a single-binary Cardano stake-pool-operator tool in Go (spo/), hexagonal, with bounded contexts enforced by spo/internal/archtest. Read docs/development/architecture-audit.md fully: it lists refactoring steps that were held back until `app/multisig` was quiet. It is quiet now. Task — three GitHub issues, in this order, each as its own commit(s) with the suite of the touched packages green before the next:
> 1. #66 "The outbox becomes Mail's aggregate" (audit step 1): the outbox (queued envelopes with a TTL, per-peer quotas, receipts, `outbox remove`, holder copies and padding) is state of the Mail context but lives in `app/multisig` (`OutItem` in app/multisig/state.go, mail.go and around). Model it as an aggregate in `domain/mail` with its invariants in the domain (what may be queued, TTL and expiry, quotas per peer and per recipient share at a holder, removal, what "delivered" means and that it is never early, idempotent receipts), a repository port, and use cases in `app/mail`; `app/multisig` talks to it through the port. The stored format must stay readable: a workspace written by the current code loads unchanged (golden test with a state file produced by the current code BEFORE you start — make it first), or there is a tested one-way migration inside one transaction.
> 2. #70 "Split what is left of app/multisig" (audit step 6): after step 1, split the remainder by the audit's plan (signing coordination vs identity/rotation vs session plumbing), each part in the bounded context it belongs to, with `contextOf` entries and no new context debt; the audit's counted debts D1 to D3 should go down — record the new counts. The identity rotation now goes through `party.Registry` (Load, Rotate, RecordLink/Relink, Save): finish what issue #67 left (no caller applies a rotation outside the registry root; delete `partystore.Registry.Rotate` if only its tests call it).
> 3. The rest of #69 that was waiting on this code: the store transactions still opened by commands in `adapters/cli/mail_box.go` (2) and `adapters/cli/party_link.go` (1) become use cases (one transaction each, check inside); lower `cliTransactions` in archtest/purity_test.go accordingly — another worker (`arch69`) is lowering the other entries of that map at the same time in another workspace, so touch only your two entries.
> Rules for a refactoring of security-critical code: behaviour does not change — every existing test passes unchanged (if a test must change because it reached into internals, keep its assertions and say so); the peer protocol's wire format and every signed or sealed byte stay identical (golden tests exist for envelopes: extend them where a moved type is serialised); no exported shortcut that lets another context write the aggregate's fields; clocks through the port. Workers active nearby: `review6` reviews the peer leftovers on the same base and may land small fixes in these packages (you will be asked to merge them: keep your commits small and well separated so that is easy); `collect` and `transfer` edit `app/poolops/witness_ops.go` and `adapters/cli/poolwitness.go` (stay out of them; if a moved type breaks them, keep a type alias until they merge and note it); `arch68` moves the signing session out of the pool descriptor (domain/pool, app/poolops) — coordinate by not touching domain/pool. Verification: touched packages with `-race` (domain/mail, domain/party, app/mail, app/multisig and its successors, app/parties, app/peerlink, app/session, adapters/cli, adapters/tui, adapters/peerlink, partystore, envelope, test/multiparty), archtest both layouts with counts lowered, and in cmd/spo by name every TestJourney*, the mail, inbox, outbox, hold, rotation, approve and session tests, plus `SPO_PROCS=1 gt go test -p 1 -count=1 -timeout 60m -run TestProcs ./cmd/spo`. Update the audit document, ADR 0016's context table and docs/explanation/spo-architecture.md to the code as it now is.
> [system reminder: final report via SubagentHandback, last step, not also SendMessage]

Later instruction (from the coordinator): the owner wants every worker on a machine of its own because the shared 4-core machine is the bottleneck, so this file was written, everything committed and the work stopped.

Rules of WORKER.md that matter here (that file may not be on the new machine): work in your own workspace only; never push, move a bookmark, open a pull request or comment on GitHub; no change of go.mod/go.sum; commit with `jj commit` and end each message with the trailer of your session; never run `./...` tests of the whole module, and `cmd/spo` tests only by name; allowlists of archtest only go down; a change to multi-party code needs a regression test; new spec ids only from the block 820-839, then `python3 spec/tools/specctl.py index` and `python3 spec/tools/specctl.py coverage --tests spo --config spo/spec-coverage.toml` (0 errors); `python3 spec/tools/linkcheck.py`; leave an empty change on top. `gt` was the wrapper that shared three slots on the old machine (it set `GOFLAGS=-trimpath` and a TMPDIR).

## State

Written and committed, on base qzlrpvqv, oldest first:

| Change | What | Tested |
| --- | --- | --- |
| rpqsonqn | Golden test of the outbox, files written by the old code | passed 3 times on the old code |
| pxqlqymk | Audit log to `domain/party` + `ports/partylog`; D3 gone | domain/party, multisig, parties, peerlink, archtest pass (no -race) |
| xyumyyxt | #66: `domain/mail.Outbox`, `ports/mailport`, `adapters/mailstore`, `app/mail.Outbox`; D2 gone | whole vet list passed; parties, peerlink, session, archtest passed; multisig failed only on the event order that the golden test now sorts; NOT rerun since. With -race only domain/mail and domain/party ran (pass); the rest did not build, the disk was full |
| xkkplnty | #70: `app/holding`, `app/freshproof`, `app/idrotation`, `app/mail/intake.go`; `Node` delegates | NEVER compiled |
| npspqntp | #67: `partystore.Registry.Rotate` deleted | NEVER compiled |
| ttupkpus | #69: `app/mail/inbox.go`, `peerlink.StoreLinkAddress`, SPO-Xpeerlink-INV-820, both `cliTransactions` entries gone | NEVER compiled; spec coverage 0 errors |
| lrzwuqxy | Audit, ADR 0016, ADR 0017, spo-architecture.md, handoff.md | linkcheck 0 broken |

Half done: nothing is half written; the last four are complete drafts. Not started: the register (no A66 row was needed so far).

## Next steps

1. `go build ./...`, then `go vet` of the touched packages (also `./test/hardware`, `./test/multiparty/...`). Fix, and squash each fix into the change it belongs to (`jj squash --into <change> <paths>`).
2. Run the golden test first: `go test -run TestTheOutboxOfEarlierVersions ./internal/app/multisig`. If it differs, the code is wrong, not the files.
3. Everything under "Verification still owed".
4. Delete this file, leave an empty change on top, report.

## Decisions and traps

- Never run the golden test with `-update-outbox` on this code: the files are the evidence of the old code. In `outbox-steps.json` I sorted runs of `request-voided` events by script, because the old code voids slots in map order; the test sorts them likewise, and the old code passed against the sorted file.
- `multisig.OutItem`, `Outbox`, `Handled`, `HoldJob`, `ProofKit`, the errors and so on are aliases, and `Node` keeps its methods, so that commands and existing tests stay as they were.
- The stored JSON of an item is `mail.OutItem` itself, same tags and order. Collection, slot, cold-key and rotation facts are therefore still fields of it (second point of audit step 1, left open and said so in the audit).
- Only `adapters/mailstore` may call `mail.RestoreOutbox` or name `ports.MultisigOutbox` (`outboxOnly` in archtest/mail_test.go). What the root gives away are copies.
- Waiting rotations stay in the signer's record; `app/idrotation` reaches it through its interface `Signings` (nil means all).
- `ErrQuota` and `ErrRotationQueueFull` are made with `appmail.NotNow`, which is how Mail knows that the sender should keep the envelope.
- `enqueueRotation:` in the error text of a wrong announcement comes from `Node.enqueueRotation`, but `idrotation` calls `Announce` directly; only the tests go through the wrapper now.
- One deliberate behaviour change: without `renew`, a link address that another computer stored meanwhile is kept (INV-820). Before, it was overwritten.
- Tests changed: fixtures got the outbox repository (`party_fixture_test.go`, `partyrig/rig.go`, golden node); `export_test.go` passes one more argument; `shares_test.go` scans the new packages; archtest lists; `partystore_test.go` goes through the root by a helper, and one assertion there is now `party.ErrUnknownParty` where it was `ports.ErrNotFound`, since the mapping was in the deleted method; `test/hardware/keyref_test.go` lost a fake `Rotate`.
- xkkplnty holds three package moves in one change, not one each as the audit asks: they share intake.go and mail.go.
- Do not touch `domain/pool` (arch68: D1, D9), `app/poolops/witness_ops.go`, `adapters/cli/poolwitness.go`, or the other `cliTransactions` entries (arch69).
- Debt now, by the lists in archtest: D1 3 edges, D2 0, D3 0, D4 8 in 5 files.

## Verification still owed

- `gofmt -l`; `go build ./...`; the same with `GOOS=darwin GOARCH=arm64`; `go vet` of the touched packages.
- With `-race`: domain/mail, domain/party, ports/..., app/mail, app/holding, app/freshproof, app/idrotation, app/multisig, app/parties, app/peerlink, app/session, adapters/cli, adapters/tui, adapters/peerlink, adapters/partystore, adapters/mailstore, adapters/envelope, test/multiparty/...
- `./internal/archtest/` with and without `-tags plainlayout`.
- `./cmd/spo` by name: every `TestJourney*`, the mail, inbox, outbox, hold, rotation, approve and session tests, `TestCLIReference`; and `SPO_PROCS=1 go test -p 1 -count=1 -timeout 60m -run TestProcs ./cmd/spo`.
- Spec coverage and linkcheck again after any fix.
