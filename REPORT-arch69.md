status: final
commit: 52c8014abb7a544329e26b15c5b945ee4e5f9331

# arch69: done (follow-up on #69)

Branch `claude/w-arch69`, with feature tip b1f3d66 merged. The Go code is that of bc8cd40, on which the full suite ran;
after it came only two lines of the handoff and your one-line CI commit.

## Done

1. **Rename.** `spo wallet rename nosuch nosuch` reported success: reproduced first by a use-case test and an end-to-end
   test, both failing. `labels.Rename` now looks the name up before it compares. An owner that exists may still be
   "renamed" to its own name.
2. **Rest of step 7**
   - `ports/custodyport` (new, Custody): `SealedOps`, `SealedStore`, `SlotAdmin`, `RecoveryAdmin` and the other ports of the
     store. `adapters/cli/custody.go` keeps aliases, so code of other workers that uses the old names compiles.
   - `app/custody` (new): `Rotation.Plan`, `Removal.Plan`, `ChangePassphrase`, `NewRecoveryKey`, `Recover`, `Rotate`,
     `RemoveSlot`, `AddAuthenticator`, `AddBackend`. SPO-Xunlock-INV-805, PRE-806.
   - New archtest `TestTheCLIChangesSlotsThroughCustody`: no command asks a store for a port that changes slots.
   - `party.AuthorityParts` replaces the CLI's table; a test fails when a field of the body view is judged by nobody.
   - `backupsink.VerifyPair` (order of `store verify --checkpoint`) and `SignState` ("signed already").
   - `providerkey.CheckEndpoint` (SPO-Xcustody-PRE-804); `platform/endpoint.CheckNode`.
   - The decline note was in the application layer already (`parties.NoteDecline`).
   - `poolwitness.go` untouched; in `party_review.go` only the table and its field names changed.

No stored format or wire form changed. go.mod and go.sum untouched. Ids 804-806 used, 807-819 free; no register row.

## Carried (reasons in the audit, step 7)

- `ExportMaterial` is a field of `cli.Deps`: its result is of Workspace state, which a Custody port may not import.
- `init.go`: settling an unknown policy change and removing an unfinished workspace are mixed with file removal that has
  no port. A mistake there deletes a workspace; it wants a step of its own.
- `store verify` and `store restore` still choose between passphrase and factors in the command.
- The attribution of a folded line stays with the renderer; the edits of `spo.toml` stay in the command.

Whether #69 closes with these carried is your decision: its three listed steps are otherwise done.

## Tests

- Full suite on bc8cd40: 142 packages passed, 0 failed: 141 by `go test`, and `cmd/spo` as a compiled test binary in two
  parallel halves covering all 378 tests (356 passed, 22 skipped).
- Not run (the 22 skips, all opt-in): `TestProcs*` 7, `TestNetlab*` 7, `TestRealS3*` 4, `TestRealVault*` 2,
  `TestMoveIsKilled`, `TestEncryptedKeysThroughGPG`. Other packages ran without `-v`, so skips in them are not listed.
- darwin/arm64 build, archtest with `plainlayout`, releasetags: ok on bc8cd40. vet, gofmt, spec coverage (0 errors), links
  (0 broken): ok on the commit above.

## Behaviour that changed

- The rename refusal above.
- `store checkpoint` also compares the MAC of the head, not only its sequence and the key, before it says "signed already".
  The location refuses such a state earlier, so this is a second line and no fault seen in use.
- New passphrases and the recovery text are destroyed when the use case returns, not at the end of the command.
- Refusal texts were moved as they were.

## Worth a look

- `add-backend` now goes through a use case; `TestRealVault*` against a real Vault was not run on it. The suite's own Vault
  and KMS stand-ins passed.
- The unlock commands are security-relevant and this move has had no review but its tests.
