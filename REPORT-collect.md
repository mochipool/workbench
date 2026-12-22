status: final
commit: fd75328401223777dac1b732f166338d03eb9027

collect, follow-up: the first DRep registration through Koios. Done.
(The report on the main task is in this file at 23d2549, describing e22dc80.)

Branch `claude/w-collect`, merged onto feature tip 84bafd0. The merge and the fix are one commit, because both touch the same files. No go.mod change from this work.

**The rule (SPO-Xparty-MODE-600, ADR 0006 amended)**
- Koios answers `[]` both for a DRep never registered and for one it does not know (another network, a database that is behind). It cannot tell them apart, so its reading stays Unknown and the adapter is unchanged.
- `drep register` now asks the second source when the first gives no answer. A definite "not registered" (Ogmios, a node) settles it with no flag.
- With no source that can say, `--first-registration` is the operator's word, as in `pool register`. It is listed under NOT CHECKED and refused when a source says "registered". A wrong word costs nothing: the ledger refuses to register a DRep twice. That is the ledger rule as I know it, not tried on a chain.
- A "registered" from the second source alone does not start an update: refused, naming both.
- `drep retire` and `drep status` are unchanged.

**Tests**
- Use case: TestAFirstDRepRegistration, 10 cases. Adapter: the existing recorded `[]` case in TestDRepStateTable already required Unknown; I only added a comment with the reason, no new adapter test.
- Journey: the stand-in now answers the recorded Koios `[]`. The command is refused once, naming the flag, and then goes through.

**Also needed by the merge**
- `offline witness` (new on the tip) named every key it did not know "a payment key". It now names DRep, committee and policy keys, its short summary mentions mints and proposals, and it opens collections with the file reader, so a mint can be exported and imported. TestJourneyMintCollected now carries its request that way.
- task-coverage counted again from the table: 53 done, 3 partly, 0 not built, 2 out of scope.

**Results on this commit**
- Full suite: 163 packages: 139 passed, 24 without tests, 0 failed. Run as three parallel parts, not one `./...`.
- cmd/spo: 362 tests, 351 passed, 11 skipped: 7 TestProcs*, TestMoveIsKilled, 2 TestRealVault*, TestEncryptedKeysThroughGPG. None of the 11 was run on this commit.
- gofmt, build, darwin/arm64 build, vet, archtest with plainlayout, releasetags: pass. Coverage 0 errors, linkcheck 0 broken.

**Limits**
- Not tried against a live Koios, Ogmios or node.
- `offline add-drep` for a DRep never seen was not examined; offline, `--first-registration` is accepted when the transfer file has no state for the DRep.
- COL-4 not started, as you asked.
- The feature tip moved again to 0ae65ae while the suite ran. It is NOT merged here; conflicts a trial merge shows: spec/domain/use-cases.md.
