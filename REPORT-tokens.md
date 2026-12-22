status: final
commit: af21069

tokens: done
Branch claude/w-tokens, code tip af21069, on feature tip 8fd88e7 (fast-forwarded before the change).

Done: spo address shows "says the registry" ticker/decimals under each asset (outputs and totals), same helper and note as the confirmations; registry off or unreachable: raw units with the reason, the query does not fail. Spec SPO-Xtokens-OUT-505. CLI reference updated. task-coverage.md: 01_queryAddress done, counts 54 done / 2 partly, stale party review sentence removed.
Test: TestAddressShowsWhatTheRegistrySaysOfAToken (registry on, off, down). internal/ports and app/multisig untouched.
Tests on this tree: fast tier pass; full suite 150 packages ok, 0 failed; archtest plainlayout ok; releasetags ok; gofmt clean; go build linux + darwin/arm64; go vet ./...; spec coverage 0 errors; linkcheck 0 broken.
Limits: only a registry stand-in was used, never the real registry.
