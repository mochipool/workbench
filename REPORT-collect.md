status: final
describes: d2398b9 (branch `claude/w-collect`, on the feature tip 556a682)

# Worker `collect`: COL-4, a shared wallet pays over a session (issue #77 item 3)

## Done

A member proposes with `wallet shared send --collect NAME`, gives the other members' slots to enrolled peers (`tx witness assign`), and queues the requests (`party request queue`). Each member reads on their own computer what leaves which wallet and approves or declines. The proposer sends when the script's number is met.

The wire is unchanged: no new message, field or payload kind, and nothing in gRPC. The request carries no script. The signer's device compares the script hash of what its **own** provider resolves with the shared wallets in its **own** store.

| Rule asked for | Where it holds | Attack test |
| --- | --- | --- |
| Only member keys of the spent script, besides stake keys | coordinator at open and again before sealing; signer again (SEC-604) | `TestAttackACollectionThatIsNotASharedWalletsPayment`, `TestAttackPaymentOfOnesOwnMoneyOverASession` |
| Inputs are the wallet's or the member's own | signer; anything else beside it is refused in silence, also certificate, withdrawal, mint, vote, required signer, second wallet | `TestAttackMoreThanAPaymentOfTheSharedWallet` (9 cases), `TestAPaymentOfASharedWalletMintsNothing` |
| Not resolved | kept "not yet checked", neither reviewed nor approved | `TestASharedWalletRequestWaitsForTheMembersOwnProvider` |
| Witness of a key not in the script | refused, slot stays empty; also another member's, or for another transaction | `TestAttackSignaturesThatAreNotAMembers` |
| Threshold already met | says so for assign, request and import; a late good answer has no effect (INV-605) | `TestTheThresholdOfASharedWalletIsMet` |
| Replay of an approval | refused for another body, and when the stored wallet changed after the review | `TestAttackReplayOfAnApprovalOnAnotherBody` |
| Own money, half-own address | shown in the review, not hidden in a sum | `TestWhatGoesAlongWithTheSharedWalletIsShown` |

Journey through the command layer of the real program, three members, 2 of 3, one declines: `TestJourneySharedWalletOverASession`.
Spec: new SPO-Xparty-SEC-604 (what is added and why it is safe) and INV-605; changed SEC-600, SEC-842, PR-002, PR-004, OUT-302. Register COL-4 closed for payments; task coverage, CLI reference and how-to updated.

## Behaviour that changes, please note

* **A payment-key request over a session for the holder's own money is now refused at the signer.** Before, only our own coordinator did not send one; the signer would have shown it. By file nothing changes.
* With `--collect`, `wallet shared send` without `--signer` asks all members, and the first M signatures complete it. The fee counts M.
* The holder must grant `--key-role payment --unscoped` to the proposer. The text of that question says what it now allows.

## Not done (carried)

* `wallet shared delegate`, `claim-rewards` and `deregister` over a session: by file, refused by PR-004 (in the COL-4 row).
* Not extended: the opt-in tests with separate processes (`SPO_PROCS=1`) and the simulated network. The journey runs three workspaces inside one test process.

## Checks

All on the tree named above, after merging the tip with security review round seven.

* Full suite, no `-race`: 183 packages, 145 passed, 38 without tests, 0 failing at the end. `cmd/spo`: 358 passed, 22 skipped (opt-in: `TestProcs*`, `TestNetlab*`, `TestReal*`, `TestMoveIsKilled`, `TestEncryptedKeysThroughGPG`). One failure on the way: `TestPTYGuidedImport`, once; it passed 5 of 5 alone and in a repeat of its whole half of the package (see below).
* `-race`, no race reported: `app/multisig`, `app/mail`, `app/signings`, `domain/signing`, `domain/party`, `domain/pool` whole; `test/multiparty` whole (107); in `adapters/cli` and `cmd/spo` the tests of parties, collections and shared wallets.
* gofmt clean; build, also for darwin/arm64; vet; archtest with `plainlayout`; releasetags.
* Specification: 3410 requirements, 0 errors; 0 broken links. go.mod and go.sum are not changed by this work.

## Found on the way

* Fixed: `party request queue` and the "send it" hint of the inbox read a stored collection past the repository (`internal/adapters/cli/party_exchange.go`, `finish.go`), so rules kept beside the collection were not applied there.
* Not fixed, not mine: `cmd/spo/tui_pty_test.go:157-163` signals the exit of the program without waiting for the goroutine that reads the terminal (`:138`). On a loaded machine `checkRestored` can miss the last bytes. `TestPTYGuidedImport` failed once that way.

## Only a real setup can confirm

A Ledger or Trezor signing as a member (the device's answer for a body with a native script input); Koios or Ogmios resolving a script address; a payment accepted by a real chain.

Issue #77: settles item 3 for payments. Stake actions over a session remain.
