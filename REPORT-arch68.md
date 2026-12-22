status: final
commit: a2cb12d

# arch68, follow-up: both leftovers of the audit are done

**(2) D1 is at zero.**
- The decoded transaction is the kernel package `domain/txview`. `app/poolops` and `domain/pool` no longer import `domain/party`; `contextDebt` in archtest is empty.
- Moved with it: `signing.KeysOf` and `signing.CheckAuxData` (were in party), `party.FeaturesOf`/`FeaturesFor` (were methods of the view), and the port package `ports/reviewport` (TxViewer, SigningApprover), so `sharedPortsImport` stays at 14.
- `poolops.MaxValidFor` is its own 7-day constant now; a test in `app/multisig` holds it equal to `party.MaxRequestLifetime`.

**(1) Step 3 is finished; nothing is carried.**
- `domain/signing/asked.go` (`Asked`, `AskedSession`, `SlotRequest`) and `request.go` (`Inbox`, `Request`, typed `RequestState`) replace `collState`, `slotState` and `storedRequest`, with one method for each change. The state-changing methods of a request (claim, approve, release, decline, reopen) refuse what its state does not allow.
- Stored bytes unchanged: `app/multisig/testdata/record-*.json` were written by the old code and committed with their test before the move (0caecd2).
- The aliases in `domain/pool/collection.go` are deleted.
- Two orders that followed Go's random map order now follow the slot number: the closing notices, and the events of voided requests.

**Green on 886eeb4** (feature tip 8fd88e7 merged): full suite with all cmd/spo tests; -race on domain/{signing,party,pool}, app/{multisig,signings,poolops}, test/multiparty; archtest in both layouts; releasetags; linux and darwin builds; spec coverage 0 errors; link check; CLI reference unchanged.

**Green on a2cb12d**, which also merges eb7c543 (spo address, #77): vet, archtest (default layout), adapters/cli, app/multisig, domain/signing, spec coverage. The full suite and -race were NOT run again after that merge.

No existing rule test was weakened. Internal tests changed names only; `CheckAuxData`'s and the required-keys tests moved with their code. Audit document (D1, step 3, aggregates) and handoff updated. No go.mod change, no wire form change, no new spec id (846-859 still free).
