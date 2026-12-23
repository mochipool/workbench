# User journey findings

What an operator runs into when they do the ten journeys of [ADR 0016](../explanation/adr/README.md) with the real `spo` binary, from an empty directory. Each row was seen, not guessed, unless it says so. The runs used stand-ins for the chain, the bucket, the authenticator and the relay, on one computer.

Severity: **blocker**, the journey cannot be finished or something is lost; **major**, a detour nobody would guess, or a false impression about money, keys or time; **minor**, everything else. The tests named `TestJourney..` in `spo/cmd/spo/journeys_e2e_test.go` and `journeys_onboard_e2e_test.go` hold what is fixed. [User journeys](../explanation/user-journeys.md) is the reader's side of this page.

## Open

Carried forward with a reason.

| Id | Journey | Severity | What happens | Suggested fix |
| --- | --- | --- | --- | --- |
| J3-1 | 3, 7 | minor | Every command beside a session asks for the passphrase again, on a bucket too. Approving one request asks twice. | **Improved, 2026-12-22.** `party approve` without an ID walks every waiting request in one opening: N approvals take N+1 prompts, not 2N (SPO-Xparty-INV-204). In the TUI the workspace is open already, so an approval asks once. **Kept:** one prompt for each command beside a session, and the second prompt of a single approval. The first opens the workspace so that the review can be read, the second confirms what was read. An agent or a socket that hands out an open workspace was rejected (ADR 0016). |

## Things that could trick an operator

Looked at with a hostile peer or thief in mind.

| What was tried | Result |
| --- | --- |
| A peer writes control characters into a message | Refused when it is written, and again on receipt; nothing reaches the terminal |
| A swapped identity file | Enrolment asks for four groups **typed from the phone call**; the wrong groups enroll nobody. The program shows only the last four, so they cannot be copied from the screen |
| A coordinator's purpose text says one thing, the body does another | The review is made from the body, and labels the purpose `its claim only` |
| A co-owner is sent somebody else's public stake key | `stake import-key` asks for four groups of the stake address, also when the key comes in a signed link card, **typed from the phone call**, and shows only its end before that. The wrong groups store nothing (S-1, fixed: SPO-Xparty-SEC-202) |
| A co-owner sends the signing key by mistake | Refused, and called no longer secret (fixed, F-7) |
| The co-owner signs away the rewards | The first line of the review: `!! the rewards of ALL owners, yours too, go to an address that is not yours: ADDR`. The block above the request holds everything that leaves or redirects funds or control, worked out from the transaction and the co-owner's own view of the chain, and an update of a pool shows each field that changes (S-2, fixed: SPO-Xparty-SEC-201) |
| A deposit is denied | The last summary said `deposit none` while 500 ADA left (fixed, F-5) |
| A stolen computer goes on after a revoke | It sees only `waiting`. It is not told that it was found out |
| A stolen computer writes before the revoke | It is the peer, as far as anybody can tell. `message` text can ask for anything. Only the phone helps; the how-to says so |
| A stale backup or an old bucket state is put back | `store attach` asks for the head printed on the first computer; `--head` is not remembered by people, see the how-to |

## Fixed in this pass

| Id | Journey | Severity | What happened | Now |
| --- | --- | --- | --- | --- |
| F-1 | 1 | major | `spo` with no arguments printed 40 commands. `session` in an empty directory complained about a genesis file. | `spo` says whether there is a workspace and what to type. A missing workspace is said first |
| F-2 | 1 | major | `spo wallet lst` printed help and **succeeded**, so a script went on | An error, exit status 1, and the nearest name |
| F-3 | 1 | minor | Help ended in two screens of global flags; a missing argument said `accepts 2 arg(s), received 1` | One line points at `spo --help`; the usage line follows the error. `init` ends with next steps |
| F-4 | 2 | major | `party init` without `--tailcat` made an identity that can never connect, with no warning | The node key is the default in light and online mode; otherwise it says `FILE ONLY` |
| F-5 | 4 | major | The last summary of a first registration said `deposit none` | `PAID by this transaction` (the amount: J4-5) |
| F-6 | 4 | blocker | There was no way to give a co-owner's **public** stake key to the coordinator. The one command that wrote it, `workspace export`, wrote every private key beside it | `stake export-key`, `stake import-key` |
| F-7 | 4 | major | Nothing refused a signing key handed over by mistake | `stake import-key` refuses it and says that it is no longer secret |
| F-8 | 4 | blocker | With an owner entered as `external`, the documented word, `party request queue` had nobody to ask, and nothing said that the word must be the name of the enrolled party | Help, the summary and the refusal say how (`poolOwner=...,bpay:PARTY`) |
| F-9 | 3 | major | A message to a party without a link card was `waiting`, for ever | It says that there is no card and how to exchange them |
| F-10 | 4, 9 | minor | Hints named incomplete commands (`party prove NAME`) or the wrong next step | Complete commands |
| F-11 | 8 | blocker | A wallet made on the offline computer could not be put into the snapshot: `offline add` knew stored names only, and nothing carries an address over | `offline add NAME --address ADDR` |
| F-12 | 4 | minor | `0 request(s) sealed into the outbox. They go when ...` | `Nothing new to send`, and `--renew` |
| F-13 | 3 | minor | Ctrl-C while the link was still being made ended with `context canceled` and exit status 1 | An ordinary end |
| F-14 | 8 | minor | A summary shown when a check stopped `offline execute` had a transaction id of 64 zeros, `computed from the signed transaction` | No id is shown |
| F-15 | 4, 8 | minor | The how-to called the file outbox the way for a pool cold key. No command makes such a request (J4-3) | Corrected |
| J1-1 | 1 | major | Offline is the default mode of `init`, and it is the one mode without sessions. An operator who takes the defaults cannot do journeys 2 to 6. `init` now says so. | `init` asks for the mode at a terminal, with a line on each |
| J2-1 | 2 | major | An identity made without a tailcat node key cannot get one, and a workspace cannot start a new identity except by `party rotate`, which announces it to every peer. The default is now right for light and online mode, but a workspace that was offline first ends here. | `party rotate --tailcat` adds the key, and the errors name it |
| J2-2 | 2 | major | ADR 0016 promises "one exchange carries identity, address and wallet proof in both directions". It takes three files for identity and address, a fourth and fifth (`party bind`, `party export --binding`) for the wallet proofs, and a sixth (`stake export-key`) for an owner's public key. | One link card each way carries identity, address, wallet proof and, with `--stake-key`, public stake keys |
| J10-1 | 10 | major | Nothing says what to do, in which order, when **your own** computer is lost: rotate the workspace policy, revoke the wallet proof, tell each peer, rotate the identity, move the funds if the passphrase was weak. The parts exist in five commands. With one computer and no backup, no command helps at all, and only `init` mentioned a backup once. | `spo lost` and `spo lost --peer NAME` print the ordered steps with this workspace's names |
| J1-2 | 1 | minor | No command lists what the workspace holds: wallets, pools, keys. After a week nobody knows whether it was `apay` or `apay.payment`. | `spo list` |
| J1-3 | 1 | minor | Names are given in three ways: `stake delegation-cert POOL apay`, `stake register apay.staking apay`, `offline add apay.payment`. | The short name or the long one is taken everywhere a key is named |
| J2-3 | 2 | minor | Which `--role` to give a peer with whom one only wants to talk is not clear. `signer` works and gives no right by itself; `coordinator` lets the peer ask for signatures within its scope. | The help of `party enroll` says what each role lets the peer do |
| J3-2 | 3 | minor | `spo outbox` says `bob has not been online yet` also when no link card of bob is here and he never can be. The hint appears when something is queued, not in the list. | The list says that there is no link card, as `message` does |
| J10-2 | 10 | minor | After alice rotated, a peer that has not accepted the announcement reads `alice has not been online`. | What waits names `spo party rotation accept NAME` while an announcement is pending |
| J10-3 | 10 | minor | `party rotate --link` finds out that a session is running only after the `y`. `announcements sealed for 0 peer(s)` after all were delivered over the link reads like a failure. | A running session is found before the question; the line about 0 peers is gone |
| J7-1 | 7 with 3, 6 | major | On a bucket workspace a `spo session` or `spo serve` kept every writing command out, on every computer and beside itself, for as long as it ran | The session is the writer only while it stores something (SPO-Xstate-INV-010). `TestJourney07AnyComputer` works beside it from two computers |
| J4-1 | 4 | major | One failed answer of the signer's chain provider while a request arrived refused that request for good, in silence | The request is kept as `arrived, not yet checked`, looked at again each minute while a session runs and at each review. Both screens say so. A definite failure still refuses in silence (SPO-Xparty-INV-201) |
| J4-11 | 4, 5 | blocker | On mainnet and preprod no signing request could be made at all: a slot was counted from the start of the network as if its Byron slots had been one second long, so the end of every transaction seemed to be years ago (`the ttl slot's time has passed`). Seen in the code while J4-2 was fixed; the journeys run on preview, which has no Byron era | Slots of the Byron era count at their own length, and a network whose Byron genesis is missing gives no time instead of a wrong one (SPO-Xparty-INV-202) |
| J4-2 | 4, 5 | major | A registration body was valid for some 27 hours and nothing changed that | `pool register --valid-for 5d`, at most 7 days. The end is shown as slot, time and what is left in both summaries, the review, `inbox`, `outbox` and the TUI, and a short one is said when the transaction is made and when requests are queued (SPO-Xparty-OUT-201) |
| J4-5 | 4 | major | The last summary, the one that is confirmed before the money moves, did not show the amount of the deposit or the fee | It shows the deposit, the fee, `LEAVES 500.196257 ADA leaves apay in all` and the validity end, worked out from the stored transaction and its inputs (SPO-Xparty-OUT-202) |
| J4-4 | 4 | major | An owner whose stake address is not registered on the chain was found after everybody had signed, by the ledger | The address of every owner is read before the body is built; `spo stake register bpay.staking PAYER, on the computer that holds the key`. No answer: `NOT CHECKED` (SPO-Xparty-PRE-201) |
| J4-6 | 4 | major | In light mode every first registration needed `--allow-unverified`, because Koios does not answer "no such pool"; a flag one learns to pass always | `--first-registration`, which answers that one question and is refused when the chain or the descriptor says otherwise. Ogmios and a node settle it without a flag (SPO-Xparty-MODE-201) |
| J4-7 | 4 | major | Changing who signs for an owner needed a new certificate, a new collection and the cold key again | `spo pool witness assign quartz bpay bob` (or `external`), while the slot is open. The transaction and the signatures stay; the party asked before reads `was withdrawn: somebody else is asked for that signature. There is nothing for you to do` (SPO-Xparty-INV-203) |
| J4-3 | 4, 8 | major | A pool whose cold key is on an air-gapped computer and whose co-owner is a peer had no short path; and no command wrote a witness file out of the workspace, so `external` could not be used either | `spo pool export-key` and `import-key` carry the public cold key; `pool register --allow-pending` leaves the cold slot open; `spo pool witness export POOL POOL.node FILE`, `pool witness sign FILE --key POOL.node`, `pool witness import`. The peer answers over the session. `party request queue` says `by-file ... the cold key never signs over a session, and nothing was sent` (SPO-Xparty-PRE-202) |
| J4-8 | 4 | minor | The session did not name the pool to finish | `finish it with spo pool register quartz apay` |
| J4-9 | 4 | minor | `attaches delegation to pool ...` once per owner, with no name | `attaches delegation of bpay.staking to pool pool1...` |
| J4-10 | 4 | minor | A closed collection that one was not asked about read like a refusal | `a word from alice that a signature is not needed any more, for something this device was not asked about. There is nothing for you to do` |
| J8-1 | 8 | minor | `offline new` asks uptime.live for the protocol parameters although Koios is configured | **Kept, and said:** the transfer file must hold the document that upstream's cardano-cli reads, and Koios has neither its form nor its governance part (spec 01_workOffline, port note). The help and the reference name the host. When it is down the refusal says what is missing and the ways out, and `--parameters FILE` takes a fetched copy, checked as the fetched one ([Xparams](../../spec/extensions/Xparams.md)). An earlier note here said Ogmios alone or a node needs no third host for this: not so for `offline new`, which neither can serve alone |
| J8-2 | 8 | minor | A metadata file that differs by its last line end was refused with no way out | `write the exact file with: spo pool metadata show POOL > FILE, and publish that at poolMetaUrl. One byte more or less counts` |
| J9-1 | 9 | minor | The inbox read `proven: proven: ...` | `proven: the key signed this device's challenge` |

## Minor items closed in the last pass

| Id | What happened | Now | Commit |
| --- | --- | --- | --- |
| J8-1 | See the row above | Settled by `offline new --parameters FILE` | e1d3d9d |
| M-1 | A relay on this computer was announced as `"this\u{20}machine"` | Plain words | 03e0aec |
| M-2 | The short-validity warning of a collection that registers no pool named pool commands | It names the commands of that collection | 03e0aec |
| M-3 | Messages and help named upstream's `01_workOffline.sh` | They name `spo offline ...` | 03e0aec |
| M-4 | The payment summary gave an amount without its unit and printed a typed address twice | Unit given, address once | 03e0aec |
| M-5 | The activity said `SigningResponse from bob` | `signature from bob` | 03e0aec |
| M-6 | An answered signing request still read `nothing is signed until you approve it` | The line is gone once answered | 03e0aec |

