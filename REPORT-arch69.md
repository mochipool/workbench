status: interim
commit: 7c7c432 (branch claude/w-arch69, on feature tip f0546472)

# Audit step 9 (D5): internal/ports divided by context

`bash tools/portsplit/run.sh` on a clean tree does all of it, in about ten seconds: hand edits (pre.py), move and rewrite (main.go, standard library only), architecture tests and documents (post.py). It stops at a declaration it has no place for and at an edit whose text is not found. No alias is left. `tools/portsplit` is for the re-application and is dropped from the final commit.

## Result
* `internal/ports`: 895 lines, was 5277 with tests; of the domain it takes `identity` alone (D5: 14, now that one, of the shared kernel). `TestTheSharedPortsTakeTheKernelOnly` replaces the list.
* 19 packages of one need each: custody `keyport signatureport factorport wrapport`; pool operations `txport poolport governanceport assetport catalystport transferport nodeport`; collaboration `partyport envelopeport proofport`; workspace state `layoutport objectport scratchport`; import `importport`; and `chainport`, shared, with the kernel's words only.
* The start-up helper no longer links `internal/ports`; a store client may link no port but `leaseport` and `streamport`.

## Not a pure move
What the one package hid, and archtest now sees:
* `poolops.RegisterPool.Parties` is a function from a name to a fingerprint, not the registry port.
* `IsHardware` and `OnDevice` moved from `app/hwkeys` to `txport`.
* `keyfile.Envelope` (from `domain/pool`), `chain.KeyHash` (from `domain/txbuild`) and `cose.LooksLikeSignedStatementInput`, `IsReserved`, `ErrRawStatementInput` (from `domain/walletproof`) are in the shared kernel. Error texts are unchanged.

## Deviations and debt
* `ports/labels` stays: the sealed store and the signers (driven adapters) use it, and an adapter may not import a use case.
* `publishedOnly`: Mail and Peer link may now import `partyport` and `envelopeport` beside `domain/party`. They used those ports through `internal/ports` before.
* `contextDebt` has 2 NEW entries, both D1 (`txport` and `poolport` name `party.TxView`), which `internal/ports` hid. post.py adds them only while the import is there, so they go with arch68's move of TxView.

## Checks
* Full suite on the applied tree: cmd/spo 357 passed, 22 opt-in skips; 154 other packages ok, 0 failed; darwin build; releasetags.
* The commit differs from that tree in the form of 16 import blocks, a comment and documents. On it: vet and archtest in both layouts, the ports tests, coverage 0 errors, links 0 broken. The full suite was not repeated.
* Rehearsal on tip 8fd88e7 (with `fast`): the unchanged script ran in 10 s; vet, archtest and the ports tests pass there. No full suite on it.
* No string literal of the ports changed, no go.mod change, no stored or wire form change.
