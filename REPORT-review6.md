status: final
c88cf3c

# Report of worker review6: security review, round six

Branch `claude/w-review6`. Contains the feature tip 84bafd0 (and so 77a1ecc). `HANDOVER.md` is deleted.

## Findings (none critical or high)

| Id | Severity | Finding | State, commit | Regression test |
| --- | --- | --- | --- | --- |
| X1 | medium | The address in a rotation announcement was vouched for only by the replaced, maybe stolen, identity | fixed 6c123e2 (SPO-Xparty-SEC-860) | TestReviewTheAddressOfARotationIsTheNewIdentitys |
| X2 | low | A thief's announcement displaces the genuine one unnoticed | fixed as far as it goes 28b2e82 (SEC-861); residual T15 | TestReviewTwoAnnouncementsForTwoIdentities |
| X3 | medium | `outbox remove` raced a send; "removed" and "delivered" were both believed | fixed 629d0b7 (SPO-Xmail-INV-860) | TestReviewAnAnswerOnItsWayIsNotTakenBack, TestMailRequestTakenOutWhileItIsSent |
| X4 | low | Each newer device revoke of a withdrawn proof was told as ending it | fixed 5146762 | TestDeviceRevokesItsOwnProofs |
| X5 | note | A holder can bring the withdrawal before the request | waived, ADR 0017 | none, read only |
| X6 | note | A holder has places for 32 recipients of one sender | waived | none, read only |
| X7 | low | The guard on the cheap key derivation (c79c94b) missed two doors: a `go:linkname` on the first line of a file, and assembly. Each lowered the floor of a built program while both archtest tests passed. No such code is in the repository; it would take a commit | fixed faf7b1c | TestReviewTheScanForOtherDoorsToTheFloor |
| WP7 | minor | The signer of a witness file was not told which address is spent | closed b695772 (SPO-Xparty-SEC-862) | TestAWitnessFileSaysWhoseMoneyIsSpent; assertions in TestJourneySharedWalletPayment and TestAWitnessFileWithAnotherScriptIsNotTheSharedWallet |

## The speed-up of the tests (c79c94b): tried, sound apart from X7

- `cmd/spo` with the release tags and with `plainlayout`, linux/amd64 and darwin/arm64: no symbol of `test/cheapkdf`.
- In the linux release build the data section holds a floor of 65536 KiB, 3 passes, 1 lane; new slots get 262144 KiB, 3, 4. Read at the tree of d9f954a, not again after the later merges.
- Slot, factor and cold-key paths all check the parameters against the floor before deriving a key. No flag, setting, environment variable or build tag changes it; `-ldflags -X` sets only strings.
- A built program refuses a cheap workspace (the author's TestTheBuiltProgramRefusesACheapWorkspace passes).
- Now also: no assembly or object files in the module, and no program links a package of `test/` (but plainstore under plainlayout) or `testdata`.
- Limit: whoever changes the source or the build can lower the floor anyway, and third-party modules are not scanned.

## A test failure on the way

The full suite on faf7b1c failed once: TestJourney02OfflineIdentityGetsANodeKey (relay refused), and netguard then reported controlplane.tailscale.com and login.tailscale.com. 16 repeats alone passed. Cause, inferred from the library's code and not reproduced: it keeps relay maps for an hour by URL, for the whole process, and a reused port gave the test an earlier test's map. Fixed in the harness (97f029d): each map has its own path. The two hosts are in the library's captive-portal check, which no `spo` build links; it is only in untagged test binaries.

## Results on c88cf3c

- Full suite `go test -count=1 -p 3 ./...`: 139 packages passed, 0 failed, 24 without tests.
- vet, build linux and darwin/arm64, gofmt clean; archtest plainlayout and releasetags passed; coverage 0 errors; linkcheck 0 broken.
- On the earlier d9f954a, not repeated since: `-race` test/multiparty (X3's tests seen to pass); `-race` cmd/spo by the handover's names; SPO_PROCS=1 'TestProcs.*(Pass|Revoke|Relay)', 4 of 4.
- On the X1-X4 code, before WP7 and all merges, not repeated: `-race` domain/party, domain/mail, app/{multisig,mail,parties,peerlink}, adapters/{peerlink,envelope}, partystore.
- Not run: opt-in tests that need real services or devices.

## Decisions and limits

- WP7: inputs are resolved with the signer's own provider and matched by payment credential. Offline or without an answer the review says "NOT resolved"; it refuses nothing. `tx witness show` and `send` do not look inputs up and say so.
- WP7 changed an existing assertion: the trap test forbade "SHARED WALLET" anywhere; it now forbids "the script of your SHARED WALLET", because the review rightly says the real wallet is spent.
- X1 changes the wire form of an announcement with an address: an older build refuses it.
- For whoever owns it: `offline witness sign` (adapters/cli/offline_witness.go:339) passes no provider, so it always says "NOT resolved". Adding `inputs: env.OwnUtxos` would look inputs up when the workspace is online. Not changed.
- Not reviewed: transaction construction, the tunnel library's internals, and what other workers merged after 607b245 (but for c79c94b). That is round seven.
- Only real machines can confirm: a private relay between machines, three devices with a holder, a rotation over a real network, the input lookup against live Koios or a node.
- No go.mod change, command, flag, setting or host of mine. I did not map the work to issue items.
