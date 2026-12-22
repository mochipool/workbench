status: final
commit: 3d5c92d (fixes: 3e6af72; merged in: claude/w-collect 65929fc and the feature tip ee987a3)

# Worker review6: COL-4, a shared wallet pays over a session

**COL-4 can be merged, from this branch.** `claude/w-collect` alone should not be: X15 and X16 are fixed only here.

| Id | Severity | Finding | Fix | Test (each seen failing without the fix) |
| --- | --- | --- | --- | --- |
| X15 | medium | The grant `--key-role payment --unscoped` was wider than needed. With a stake grant beside it, the proposer could ask the stake key for withdrawals, deregistration and a DRep. It covered every shared wallet of the member's, those with other people too. | A scope names the wallets by script hash; `--unscoped` does not stand for one (new SPO-Xparty-SEC-866) | `TestAttackPaymentOfAWalletThatWasNotGranted`, `TestAttackAWalletThatWasNotGrantedIsRefusedWhenItIsKnown` |
| X16 | medium | The member's own money could be spent beside one input of the wallet's, which goes round "one's own money by file". It was shown. No command builds it. | refused | `TestAttackMoreThanAPaymentOfTheSharedWallet` |
| X17 | low | Wallets of the same members with and without a stake part have one script: the wrong name, and money that left could read as money that returns. | the whole address is compared | `TestTwoWalletsOfOneScriptAreNotConfused` |
| X18 | low | The wallets were read once: one removed while the operator read did not void the approval. | read again before the signature | `TestASharedWalletIsGrantedByNameAndReadAgainBeforeTheSignature` |

## Your six questions

1. **The grant**: X15. The payer of a pool registration and other payment slots stay by file on both sides. The device call for a peer (X9) lets no payment key join that was not asked for.
2. **Own provider, own wallet**: a spent input or another answer between review and approval voids the approval. Overlapping members: X15, X17. A lying provider: see the risks.
3. **Silence** is right towards the peer: an answer would say which wallets and keys are there. The operator sees the refusal, with sender and reason, in the session and in `party events`. The how-to now says that the proposer is not told.
4. **Own money refused at the signer**: right, and X16 closes the way round it.
5. **finish.go, party_exchange.go**: sound; the rules of the repository now apply there too.
6. **Threshold, late answers, replay**: sound. A late answer is verified and has no effect; an older request or another body is refused.

## Changes to note

* The command is now `spo party scope PEER --key-role payment --shared-wallet NAME` (also in `party enroll`). `wallet shared show` prints the script hash.
* This departs from the rule given to `collect` ("inputs are the wallet's or the member's own"): the member's own are refused.
* A scope with a wallet is a new field of the party record. An older `spo` is expected to refuse such a record (strict reader; not tried).

## Residual risks for the owner

* A member's own chain provider that lies together with the proposer can have another output of the member's key taken for the wallet's. Where the money goes is still shown truly.
* With M of 1, one member's yes moves the money. The review says "1 of N".
* A request still in the outbox when the signatures are complete goes out; its answer has no effect.

## Checks

On 3e6af72; 3d5c92d differs from it in documents only:
* full suite: 147 packages passed, 0 failed
* -race, no race: 22 multi-party packages whole; in `adapters/cli` and `cmd/spo` the tests of parties, scopes, collections, sessions and shared wallets
* gofmt, build, darwin/arm64 build, vet, `plainlayout` archtest, releasetags: clean
* on 3d5c92d: specctl 3418 requirements, 0 errors; 0 broken links

## Not covered

A real Ledger or Trezor as a member, a real provider for a script address, a real chain; the opt-in tests with separate processes and the simulated network for this feature.
