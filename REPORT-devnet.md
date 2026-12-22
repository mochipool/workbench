status: final
f95680b (the commit after it adds only this file)

devnet: done. Branch claude/w-devnet, tested at f95680b, which contains the feature tip b1f3d66.

DONE
- #55: depth is read from the blocks. Node socket: block, slot, exact depth. Ogmios: followed over a WebSocket while waiting. Both ran against a real node, with a rollback.
- #42 for a self-hosted service: cardano-node 11.0.1 and Ogmios 7.0.0, prebuilt releases, on a private Conway network (tools/devnet.sh, spo/test/devnet). HANDOVER.md is deleted.
- Docs: "Chain" in real-service-tests.md, node and Ogmios checklists, spo-cli.md, ADR 0006, handoff, owner decisions, register N1, N6, G1, DEV-1 to DEV-5. Spec: Xchain (746-750), Xconfirm 740-745.

EXERCISED ON A REAL LEDGER / ONLY ON STAND-INS / NOT TRIED
- Payments: ADA; tokens minted, sent, burned; submitted through the node and through Ogmios / hardware and multi-signature wallets / -
- Stake: register, delegate, vote delegation, real reward claim, deregister / - / -
- Pool: register, update, retire, deposit back, co-owner and cold key by file, pool vote / signing by session, relay, mailbox / a block made with an spo certificate
- Governance: DRep register, vote, tally, retire; information, no-confidence, treasury and parameter actions / hard-fork, committee, constitution, committee votes / an action enacted
- Scripts: a guardrails script that always succeeds, evaluated by Ogmios / - / a public network's script; preview
- Ogmios: 7.0.0 without a key / keys, rate limits, faults / Demeter, any hosted one, 6.x
- Node: 11.0.1 / - / 10.5.3, any public network

TESTS
- Full suite at f95680b: 142 of 143 packages with tests passed. FAILED: test/multiparty, TestMailExpiredIsShownAndNeverSent. A rerun of that package passed. The merge before it (7839b82) passed 143 of 143.
- That failure is not from this branch: under load it also fails on the untouched tip b1f3d66 (3 of 64 processes of 10 runs; 2 of 112 on ours). It is a race in the test: mail_test.go:289 moves the clock before the session has noted its start (session.go:194), and mail that ran out before the start is not announced (session.go:491). Fix: wait until the session has begun. Not changed here.
- Real network: money (both), governance and the adapter tests passed on 7839b82. Pool, rewards, guardrails and rollback passed on EARLIER builds and were not repeated after the last merges.
- gofmt, vet, darwin build, plainlayout, releasetags clean; spec coverage 0 errors; links 0 broken.

PRODUCT FAULTS FOUND AND FIXED, each with a test without a node
- constitution, committee and ratify state could not be read from a node
- actions and votes of the current epoch were missing on the node adapter
- Ogmios: an idle account read as "not registered"; a term without an end read as an epoch
- the node's parameters lacked cost models and prices
- providers "disagreed" while a transaction was in one mempool only (an expectation in txstatus_test.go changed on purpose)
- wrong advice while a ballot waits: worker jmin fixed the same; theirs was kept (Xparty-OUT-886), so party_exchange.go is unchanged

DECISIONS
- Own WebSocket client from the standard library; go.mod untouched.
- Docker Hub refused (429), so GitHub release archives were used. The node's checksum matches the published one; Ogmios publishes none, so its archive is unchecked.

OPEN
- DEV-1 (major): the live governance state on mainnet is large and unmeasured. When it cannot be read, a tally falls back to the epoch-start list WITHOUT saying so.
- DEV-2: gouroboros 0.227.3 would replace two files (go.mod and vendorHash change; owner's choice).
- DEV-3: Ogmios votes are of the epoch's start. DEV-4: Ogmios alone needs --allow-unverified for stake register.
- DEV-5: evaluating a script on preview may be refused: 100000 slots of validity, 25920 foreseeable.
- Minor: `spo capabilities` lists the node socket twice.

ISSUES: #55 settled. #42 settled for a self-hosted Ogmios and a private network; stays open for Demeter and a public network.
