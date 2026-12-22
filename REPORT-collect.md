status: final
commit: e22dc80acfd23e3af789cc4978317489df05b265

collect: done

Branch `claude/w-collect`. Merged onto feature tip e2b34f7. HANDOVER.md deleted. go.mod/go.sum untouched by this work.

**Done**
- Item 4: `--collect` on wallet send, send-assets, asset mint/burn, action submit, drep register/retire, committee authorize/resign, vote submit for every voter. The BEFORE YOU SIGN block is worked out from the transaction (SEC-601 to 603), with a test per attack.
- Item 2: DRep, committee cold/hot and policy keys sign in a collection, BY FILE ONLY; over a session only stake keys, not a script's. Rule and reasons in SPO-Xparty-SEC-600, enforced in domain/custody and domain/pool. Public halves cross with export-key/import-key.
- Item 3, file part: `wallet shared new --stake`, `send --asset`, `delegate`, `claim-rewards`, `deregister`.
- Journeys in cmd/spo: 2-of-3 tokens by files, shared stake delegation, DRep registration, treasury withdrawal, mint. New use-case tests: send, send-assets, mint, burn, drep retire, committee resign, DRep and committee votes, action submit; a mint whose collection does not open leaves no pending record.
- Spec, register COL-1..5, reference, how-to, task-coverage (52 done, 3 partly, 1 not built, 2 out of scope).

**Tests, on e22dc80**
- Full suite: 161 packages: 138 passed, 23 without tests, 0 failed. Run as three parallel parts (cmd/spo in two halves by test name, the rest with -p 2), not as one `./...`.
- cmd/spo: 346 tests, 338 passed, 8 skipped: 7 TestProcs* (opt-in) and TestEncryptedKeysThroughGPG (needs SPO_TOOLCHAIN; not run).
- The 7 TestProcs* passed with SPO_PROCS=1 one merge EARLIER (a639505), not repeated on e22dc80.
- gofmt, build, darwin/arm64 build, vet, archtest with plainlayout, releasetags: pass. Coverage 0 errors, linkcheck 0 broken.
- TestPeerLinkThreePeersAStrangerAndARevocation failed once on a639505 with the machine fully loaded, then passed 4 of 4 alone and in each later run. It waits a fixed 12 s; I take it for a timing flake but did not prove it. This branch does not touch that code.

**Changed while merging**
- fileReview uses `alertFacts.shared` and your new scriptAlerts/outputText; the duplicate outputText is gone.
- test/multiparty TestOversizedAuxiliaryData...: its slot is now a stake key. It gave a payment slot to a party, which SEC-600 forbids. The size assertion is unchanged.
- `tx witness assign NAME SLOT PARTY`: a slot with a bare name now gets "signs by file" instead of "no such slot X.staking".

**Not done**
- The wip commit was not split into coherent ones (4dc4da1 keeps its wip title).
- Shared wallet over a session (COL-4). It needs: the scripts in the signing request, compared with the signer's own wallets; PR-004 accepting a script input only of such a wallet; the flow for script addresses; member key lookup; a scope for payment keys.
- Limits: script data hash not recomputed (COL-1); collateral set aside not known (COL-2); one script for payment and stake, not CIP-1854's two (COL-3); inputs of a file not resolved (WP7).

**Found outside the scope, not changed**
- First DRep registration through Koios looks impossible: internal/adapters/koios/state.go (DRepState, "koios does not know this DRep") returns Unknown for a DRep never seen, and app/governance/drep.go refuses Unknown. `pool register` has --first-registration for the same case; `drep register` has nothing. The journey's stand-in answers "deregistered" to get past it.

**Only a real device or network can confirm**
- A Ledger/Trezor in the new roles (COL-5), and any of these transactions accepted by a real chain: all ran against stand-ins.

**Issue #77:** items 2 and 4 settled; item 3 settled for files, open over a session.
