status: final
commit: 73f7940 (this file is the only change after it)

# review6: round six re-applied on the moved code, and round seven

**Round six can be merged and closed.** The branch contains the tip up to b1f3d66.
No finding of round six or seven is critical or high, and none is left open.

## Round six at its new places

* X1 in app/idrotation (Authorise checks the signature of the address), X2 in app/idrotation (Take), X3 in
  domain/mail (Leave, Stayed), app/mail and app/holding, X4 in app/parties, WP7 in adapters/cli (witnessinputs.go).
* X1, X2, X3 and X4: each regression test was run without its fix at the new place and failed, and passes with it.
* app/multisig/testdata/outbox-steps.json was made anew. The only differences are the new field `leaving` and the
  record hash that follows from it, in the deliver, flush and give-to-holder steps.

## Round seven (607b245..1e414ea)

| Id | Severity | What | State |
| --- | --- | --- | --- |
| X8 | low | The review of a file said "it spends your SHARED WALLET" on the word of the file's maker, and did not find inputs of a wallet with a stake part; `offline witness sign` looked no inputs up. | fixed; no test for the `offline witness sign` part |
| X9 | medium | HW-2 over a session: a peer in scope asks for the stake key with a body that retires the pool, and the device was made to sign with the pool's cold key too (or the DRep key, with an unscoped grant). The witness was dropped and the operator saw the body, but a peer on a network caused a cold-key signature. | fixed, SPO-Xparty-SEC-863; two tests, each fails without its half of the fix |
| X10 | medium | A mint under the script of a shared wallet that the signer has not recorded hid, offline, that the same signature can empty that wallet. | fixed, SPO-Xparty-SEC-864; test fails without the fix |

Effect of X9 for operators: when a peer's request names an authority key on the same device, the device may refuse
the body. That signature is then made by witness file.

Read and found sound: SEC-600 at open, assign and read; `offline witness`; the S3 lease (S3R-1); `spo node-keys`
(ONE-1); CIP-100; `drep register --first-registration`. HW-2 stays accepted for witness files.
Details and what was not reviewed (real devices, real S3, systemd, other CIP-100 signing tools):
docs/development/security-review-2026-12.md, "Round seven".

## Checks on 73f7940

* Full suite: 141 packages passed, 0 failed (cmd/spo ran as its own `go test`, beside the other 140).
* `-race` on the multi-party packages and test/multiparty: 11 packages passed, no race. cmd/spo was not run with -race on this tree.
* gofmt, vet, build, darwin/arm64 build, archtest with plainlayout, releasetags: ok.
* specctl coverage: 3380 requirements, 0 errors. linkcheck: 0 broken.

## Notes

* The tip moved to 1b5feb4 (transaction builder on Blink Labs' types) while the suite ran. It is not merged or
  reviewed here. A trial merge conflicts only in spec/domain/use-cases.md, which `specctl.py index` writes anew.
* TestJourney02OfflineIdentityGetsANodeKey failed once in an earlier full run. The likely cause, a relay map cached by
  URL while a port was used again, is inferred. Fixed in 97f029d and not seen since.
* New spec ids: Xparty-SEC-863 and 864.
