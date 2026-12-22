status: final
commit: 2844c52a86a48c0a68d89a89b7da54fbb1c48c6d

# arch69: done

Branch `claude/w-arch69`, with feature tip 48b2f55 merged (contains 77a1ecc). The tip has since moved to
e2b34f7, not merged here. A trial merge conflicts only in the generated `spec/domain/use-cases.md`:
run `python3 spec/tools/specctl.py index`, then `git add` it. HANDOVER.md is deleted.

## Done (#69)

The CLI's own store transactions in `assetmeta`, `checkpoint` (2), `provider` (2), `rename` (2) and
`store_purge` are use cases. `cliTransactions` went from 11 to 3: `mail_box.go` 2, `party_link.go` 1.
The merged tips added none.

- `app/checkpointkey`: `StoreRecords` compares and replaces; the clock is a port, its `clockDebt` entry is gone. SPO-Xbackup-INV-800
- `app/peerlink`: `ListRetired`, `PurgeRetired`, audit entry and deletion in one transaction. SPO-Xparty-INV-801
- `app/providerkey` (new): `Set`, `Clear`, `Find`. SPO-Xcustody-OUT-802
- `app/registry`: `GenerateRequest.Set`, `ErrRecordChanged`. SPO-Xconfirm-INV-803
- `app/owners` (new): `Rename`, `FindIn`, `Merge`

Race tests exist for the check-then-act cases. The audit document (D4, D8, step 7) is updated.
Ids 804-819 are free; no register row; go.mod and go.sum untouched by this work.

## Not done

- `mail_box.go` (inbox read, inbox delete) and `party_link.go` (storing the chosen address): kept out of scope by the brief; small.
- The rest of step 7, listed in the audit: `SealedOps`, `SlotAdmin`, `RecoveryAdmin` still owned by the CLI; the review
  rules and decline note of `party_review.go`; the check order of `store verify --checkpoint`; the provider endpoint checks.
  So #69 is not fully settled.

## Tests, on the commit above

- Full suite: 139 packages passed, 0 failed: 138 by `go test`, and `cmd/spo` as a compiled test binary in two parallel
  halves that together cover all 341 tests (333 passed, 8 skipped).
- Not run (the 8 skips): 7 `TestProcs*` (need `SPO_PROCS=1`), `TestEncryptedKeysThroughGPG` (needs `SPO_TOOLCHAIN`).
  The other packages ran without `-v`, so skips in them are not listed.
- openssh-client was installed here: without `ssh-keygen`, `TestCheckpointStandardDirSinkRoundTrip` and
  `TestCheckpointHardwareS3RoundTrip` skip silently. Both ran and passed.
- Build, darwin/arm64 build, vet, gofmt clean; archtest with `plainlayout` and releasetags ok; spec coverage 0 errors; links 0 broken.
- The handed-over code needed no fixes.

## Decisions

- One output changed on purpose: `provider token clear` with nothing stored prints "No token was stored." It used to claim
  a removal. The exit code is still 0.
- The new refusals appear only when another writer comes in between. The workspace has one writer at a time, so they are a
  second line of defence, not fixes for faults seen in use.
- `asset meta generate --set` still keeps the fields when the entry is then refused, as before.

## Found, not changed

- `spo/internal/ports/labels/list.go`, `Rename`: equal old and new names return nil before the lookup, so
  `spo wallet rename nosuch nosuch` reports success (from reading the code; not reproduced).

Nothing here needs a real device, network or service to confirm.
