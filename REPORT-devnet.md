status: final
3c0c451 (the commit after it adds only this file)

devnet: done. Branch claude/w-devnet, code at 3c0c451. It contains the feature tip 4092e89: gouroboros 0.227.3, the signing aggregate, gRPC, review round seven. The only commit after that on yours, 556a682 (docs), merges without a conflict.

DONE
- The library replaces n2c/raw.go and govreply.go; n2c/depth.go is gone too (follow.go). Every behaviour and test I had added stays.
- (1) DEV-1 is not silent. `vote tally` and `vote create` print a WARNING with the reason when the list is only that of the epoch's start, also when it is empty. That holds for Ogmios always, too. Tests need no node. SPO-Xchain-OUT-751.
- (2) `spo capabilities` lists the node socket once; asserted in TestProviderSetNodeAndCapabilities.

TWO MORE FAULTS FOUND AND FIXED (money; each with a test without a node)
- `stake deregister` over the node checked returning deposits in the list of the epoch's start. An action submitted in the same epoch was not seen, and its deposit would have gone to the treasury. It reads the live state now and refuses. With Ogmios alone no live list exists: the summary says "NOT CHECKED", it does not refuse. SPO-Xchain-OUT-752.
- The node adapter said "rejected" for a transaction that was already in the mempool or a block, so an operator could pay twice. The outcome is unknown now, as over Ogmios. Found because the money journey failed once on such an answer. SPO-Xchain-INV-753.

TESTS AT 3c0c451
- Full suite: 147 of 147 packages with tests passed. gofmt, vet, darwin build, plainlayout, releasetags clean; spec coverage 0 errors; links 0 broken.
- Two earlier full runs, both at ad7f17e (the merge before), had 146 of 147, each with a different failure that did not repeat:
  - cmd/spo TestPeerReviewShowsWhatTheRegistrySaysOfAToken: the test's own relay refused a connection, while two private networks ran beside it. netguard also failed that run for controlplane/login.tailscale.com. Those names are in Tailscale's captive-portal check, which is linked into the test binary and not into `spo` (go list -deps, with and without the release tags). Package rerun passed; so did the untouched tip 0ee88b1.
  - domain/walletproof TestStrictParserBoundsAreCheckedBeforeAllocation (strict_test.go:311): 5864 bytes allocated. I think it counts the whole process's allocations, not proven. 320 reruns passed. Package not touched by this branch.

REAL NETWORK (cardano-node 11.0.1, Ogmios 7.0.0) AT ad7f17e, NOT REPEATED AT 3c0c451
- All passed: adapter reads and agreement, following, second submission, money (node and Ogmios), governance, guardrails, pool, rewards, rollback with depth.
- The merge after it changed product code in four files only: cli/collectreview.go, hwcli/sign.go, app/multisig/signer.go, ports/hardware.go. None is a chain adapter or the transaction builder.
- The first money run on the new library, before the fix above, failed on both providers: the faucet's inputs were already spent. The journeys share one faucet and four ran at once; that is the likely cause, not traced to the other transaction. It passed in the second run, where it did not share the faucet.
- Governance now also tries to deregister right after submitting an action, and is refused.
- TestAgainstARealNode (node 11.1.3) was not run by me.

DECISIONS
- An old second list no longer "disagrees" with a live first one that has more; a live second one with a deposit the first lacks still stops the deregistration.
- With Ogmios alone I chose a note over a refusal: a refusal would block every deregistration there.

OPEN
- DEV-1: size and time of the live governance state on mainnet, unmeasured. DEV-2, DEV-3 closed.
- DEV-4: Ogmios alone needs --allow-unverified for stake register. DEV-5: evaluating a script on preview may be refused.
- Only a public network can tell: Demeter and hosted Ogmios, preview/mainnet, node 10.5.3, an enacted action, a block made with an spo certificate.
- From before, not rechecked: the race in multiparty TestMailExpiredIsShownAndNeverSent (mail_test.go:289).

ISSUES: #55 settled. #42 settled for a self-hosted Ogmios and a private network; open for Demeter and a public network.
CLEAN-UP: networks stopped, image and scratch removed. go.mod/go.sum changed only through your merges.
