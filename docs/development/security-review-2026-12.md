# Security review, December 2026

This page holds ten reviews. [Round ten](#round-ten-the-stake-actions-of-a-shared-wallet-over-a-session-the-fixes-of-round-nine-and-spo-status), the last, covers the stake actions of a shared wallet over a session, the fixes of round nine and `spo status`. [Round two](#round-two-the-peer-link-the-mail-and-the-workspace-state) covers the peer link, the mail and the workspace state in a bucket. [Round three](#round-three-holder-peers-and-the-session-in-the-tui) covers holder peers and the session inside the TUI. [Round four](#round-four-one-card-meeting-turns-on-a-bucket-and-the-co-owner-registration) covers the cards and the new dial key, sessions on a bucket, and the registration with a co-owner. [Round five](#round-five-checkpoints-the-relay-shared-wallets-hosts-the-tui-and-the-release) covers signed checkpoints, a second security key, `spo relay`, collected signatures and shared wallets, the hosts, the TUI and the release. [Round six](#round-six-the-new-node-key-withdrawn-proofs-holders-the-outbox-and-several-approvals) covers what was merged beside round five. [Round seven](#round-seven-signatures-collected-by-file-one-device-call-and-governance-documents) covers `--collect`, witness files in the transfer file, one call to a hardware wallet and the author signatures of governance documents. [Round nine](#round-nine-the-transaction-builder-the-vault-and-kms-adapters-and-the-koios-adapter) covers the construction of transactions, the Vault and KMS adapters and the Koios adapter.

A review of the work merged for [ADR 0016](../explanation/adr/0016-one-binary-peer-mail.md): the wallet proof between peers, the ADA Handle lookup, the Ogmios adapter, the backup sink on the standard library's HTTP client, and what the removal of the relay left. It covers the changes `dfdba116..84e738f8`. The reviewer did not write the code. It was read and tested in process, against stand-ins: no real device, Ogmios, Koios, S3 or STS was used.

Paths in the table are under `spo/internal/`, with the line numbers after the fixes of the review itself. R4 and R7 to R13 were worked on afterwards (issues #50 to #52); their evidence names the code as it was found.

## Findings

No finding is critical. The one major finding is fixed, and of the others all are fixed but R11, which is kept on purpose, so none is open that needs an entry of its own in the [concerns register](./go-reference-implementation-concerns.md).

| Id | Severity | Component | What can happen | Evidence | Fix or recommendation | Status |
| --- | --- | --- | --- | --- | --- | --- |
| R1 | major | Wallet proof, `party cosign` and `party prove --key` | A pool cold key that was imported under a payment name, in a workspace that knows its pool only by the id, signed a proof. `cosign` printed the signature for another member; `prove` signed and refused the answer only afterwards. The role history does not show such a key, and SPO-Xwalletproof-SEC-075 says a known pool id never signs. The signed text is a wallet proof and cannot serve as a transaction or a certificate, so the harm is a cold key in use and its public key shown, not a loss of the pool. | `adapters/cli/party_proof.go:243`, `:468`; `TestReviewAKnownPoolIDNeverSignsAProof` failed before the fix | Both commands refuse a known pool id (the workspace's own, or one in an enrolled party's scope) before the vault or a device is asked to sign | fixed |
| R2 | minor | `party cosign` | A member is asked to vouch for a device and saw only its fingerprint. Someone who passes on a text for his own device relies on the member not comparing 32 characters. | `adapters/cli/party_proof.go:332`, `:481`; `TestReviewCosignNamesTheDevice` | The question says for both devices: this device, "your party NAME", or "not a party you enrolled" | fixed |
| R3 | minor | Hardware proof | Whoever can change a stored signing file could write two paths in it, `path` and `Path`. Go took the last one for the check, and the device tool is expected to read `path`, so the check saw another path than the one signed with. The answer must still verify for the key that was asked for, which limits the use. | `adapters/hwcli/proof.go:93`; `TestReviewASigningFileWithTwoPathsIsRefused`: the stand-in was asked to sign | A repeated key, or one that differs from `path` only in case, is refused | fixed |
| R4 | minor | Provider API key | The stored key is not tied to its endpoint. Whoever can write `spo.toml` changes the `url` of `[ogmios]`, or names another provider's token in `token_record`, and the next command sends the key to that https host. For Vault and KMS a file that others can write is refused as the authority; for this key it is not. `provider set ogmios --url NEW` also keeps the key; it says so. | `adapters/cli/envflow.go:274`, `adapters/cli/provider.go:98`; `TestReviewAnUntrustedFileDoesNotGetTheAPIKey` in `spo/cmd/spo` is skipped and fails with `SPO_REVIEW_OPEN=1` | The key is stored with the scheme, host and port of its endpoint and sent only there; a key without one (stored earlier) is withheld until stored again, not bound on first use; a file untrusted for a reason of its own stores and releases no key. A platform that cannot check the file is left to the binding (SPO-Xcustody-SEC-101 to 103) | fixed |
| R5 | minor | S3 sink, reads | A download without a stated length that was cut at its deadline could be reported as complete: 37 of 2000 bytes and no error. The server sees the connection close, ends the body in good order, and that end wins the race. The SHA-256 of the pin or of the upload catches the short file, so nothing wrong is restored; but the operator is told that the object was changed, and the partial file is deleted instead of resumed. | `adapters/objstore/s3/s3.go:306`; the existing `TestS3DeadlineDoesNotTrustTheSinksContentLength` failed repeatedly on the loaded machine; `TestReviewAnEndAfterTheDeadlineIsNotTheEndOfTheObject` | An end that arrives after the transfer was cut is reported as the cut | fixed |
| R6 | minor | S3 sink, credentials from the environment | A long-term key passed the check when any token and an invented expiry stood beside it. AWS would refuse the request, but the rule is to refuse before anything is sent. | `adapters/objstore/s3/creds.go:49`; `TestReviewALongTermKeyWithAnInventedExpiryIsRefused` | A key id that AWS marks as long-term (`AKIA`) is refused. The expiry stays the operator's word; AWS enforces the real one | fixed |
| R7 | minor | ADA Handle | `party show NAME` looks the handle up unless `--no-lookup` is given, and so tells one or both providers that this machine is interested in the peer's address. `party list` asks only with `--handles`. | `adapters/cli/party.go:248`, `:593` | Opt-in with `--handles` in both, as said in the line that says nothing was looked up (SPO-Xparty-OUT-102) | fixed |
| R8 | note | S3 sink, web identity | `AWS_ENDPOINT_URL`, often set for a compatible store, is also where the web identity token is sent. The AWS SDKs do the same, and it must be https. | `adapters/objstore/s3/creds.go:159`, `s3.go:165` | The token goes to `AWS_ENDPOINT_URL_STS` or the region's STS; with `AWS_ENDPOINT_URL` and no STS variable a web identity is refused (SPO-Xbackup-SEC-101) | fixed |
| R9 | note | Wallet proof | The signed text does not name the network. The nonce and both devices bind it to one question, so an answer cannot be moved; a peer that names no address is simply not told which network was meant. | `domain/walletproof/challenge.go` | The signed text is `spo-wallet-proof-v3 network <magic> ...`; version 2 is replaced, not accepted beside it (SPO-Xwalletproof-SEC-104) | fixed |
| R10 | note | Ogmios | The first network check holds a lock during its request. Callers that wait for it do not see their own cancellation until it returns. It cannot be bypassed: a failed check is not kept and a wrong network is. | `adapters/ogmios/client.go:449` | The check is guarded by a channel a waiter can give up on (SPO-Xconfirm-INV-101) | fixed |
| R11 | note | Relay leftovers | `parties.SetPeerProof` has no caller, and no transport answers `ports.ErrIdentityRefused`. Neither weakens admission. | `app/parties/proof.go:202`, `app/multisig/outbox.go:193` | Kept. The peer mail work calls `SetPeerProof`; `ErrIdentityRefused` is the stated behaviour of the outbox for any transport (SPO-Xpeerlink-OUT-099), its file is being rewritten by that work, and removing it would withdraw the requirement | kept |
| R12 | note | Relay leftovers | The sealed address of a removed relay (`relay.addr`), which holds a pre-shared key, stays in an old workspace and in its backups, and no command deletes it. | `ports/party.go:386`, SPO-Xparty-INV-043 | `store purge-retired` lists and, after a typed word, deletes both retired kinds, with an audit entry; `store verify` says they are there (SPO-Xparty-IF-103) | fixed |
| R13 | note | Script wallets | The costliest script found that a peer can send (16 KiB, 12 unsigned keys) took 0.06 to 0.27 s to judge on a loaded machine. It is judged again for each accepted proof on every `party list` and `party show`. | `domain/nativescript/script.go:301`, `app/multisig/proof.go:591`; `TestReviewTheCostOfAPeersScriptIsBounded` | A script over 256 parts or 64 keys is not evaluated; the verdict is kept with the proof, bound to a hash of what was judged (SPO-Xparty-INV-106) | fixed |

A cold key of a pool that neither workspace knows still cannot be recognised. That is WP3 in the register, an accepted residual.

## Checked and found sound

**Wallet proof.** By reading, with the existing tests:

* The text has its own label; no transaction hash, certificate or policy message can take its form. Reserved prefixes keep other signing commands from producing one.
* The nonce, both devices, the wallet and the window are signed and compared. A question takes one answer and is removed in the transaction that accepts it. The clock allowance applies only before the start of the window, not after its end.
* COSE is parsed strictly; small-order keys are refused.
* Native scripts are judged as the ledger does, repeated keys and time bounds included. A script that needs no signature, an unknown slot and a Plutus script are never shown as proven. Depth, size and the number of keys are bounded.
* A staking part beside a proven key is never called proven, and what the peer only says is called its word.
* No proof feeds an authorisation decision.

**ADA Handle.** The policy id is fixed per network, and names are limited to the handle alphabet, so escapes, bidirectional marks and look-alike letters cannot be shown. A failed read, a disagreement and a truncated answer are "unknown", never "none".

**Ogmios.**

* The key travels only in a header. Redirects are not followed, plain http is only for the loopback, answers are bounded and amounts are read as exact integers.
* Text from the server is cleaned before it is shown.
* A submission is not repeated, its id is compared with the local one, and an unclear answer is reported as unknown.
* In the governance reads, one row that does not decode makes the whole answer unknown.

**S3 sink.**

* The hash of the streamed body is signed and sent as a checksum. Puts only create. https is required, redirects are not followed, and answers and listings are bounded.
* Object names keep to a fixed alphabet, and names from the store are cleaned before they are shown.
* The token file is read only through trusted directories. The answer of STS is parsed strictly, and credentials that live longer than 12 hours are refused. No secret was found in an error text.

**Relay removal.** `party serve` refuses an empty list of allowed peers. The retired records are never read.

## Not reviewed

* Real devices and live services: what a Ledger or Keystone shows and signs, a Demeter or Ogmios endpoint, AWS and STS.
* The tailcat library, and the peer link below the changes of this range.
* The terminal interface after the session code was removed, beyond a look at the added lines.
* Of the Vault and KMS adapters, `sigv4.go` and `stsweb` (round nine read the rest). R6 concerns the S3 sink only; whether KMS takes a long-term key with an invented token was not checked.
* ADRs 0005, 0006 and 0014 were read in part, so agreement with every decision in them is not claimed.
* Of the Koios adapter, the parsing of proposals and vote tallies (round nine read the rest).

# Round two: the peer link, the mail and the workspace state

A second review, of the work that followed: the peer link over tailcat, the mail with `spo session` and `spo serve`, and a workspace whose sealed state is kept in a bucket. The reviewer did not write the code. It was read and tested in process, with the fake tunnel, real tailcat engines on an in-process DERP server and the S3 stand-in; nothing met a second machine, a real bucket or a host with systemd.

Paths are under `spo/internal/` unless they start with `cmd/`, with the line numbers after the fixes. "Read only" in the evidence means that no test shows the finding.

## Findings of round two

No finding is critical or major. None lets a peer get something signed, send as another party, or put an envelope before the handler without being enrolled. In this table an enrolled peer is the attacker unless another is named.

| Id | Severity | Component | What can happen | Evidence | Fix or recommendation | Status |
| --- | --- | --- | --- | --- | --- | --- |
| S1 | minor | Peer link, revocation | The listening loop read the access list and applied it a moment later. A revocation in between was overwritten by the older list, and the tunnel went on admitting the revoked key until the next change of the roster. The roster check and the Hello still refused it, so no envelope got in. | `adapters/peerlink/link.go:357`; `TestReviewAnOlderListNeverFollowsARevocation` failed before the fix | The two changes of the list exclude each other | fixed |
| S2 | minor | Peer link, address of a card (T12) | The address in a card chose the host and port that this device then contacts, its own loopback and the cloud metadata address included, and could turn off the check of the relay server's certificate. The contact is a STUN packet and a TLS connection, no chosen content; the peer or its relay sees when this device is online and from where. | `adapters/tailcat/stream/address.go:142`, `adapters/tailcat/peertunnel/peertunnel.go:139`, `:239`; `TestReviewAPeersAddressCannotNameAnyRelay`, `TestReviewAnUnsafeRelayIsNeitherImportedNorDialled` | At the import, and before a dial for a stored address: no "do not verify", no loopback, link-local, multicast or unspecified address, only a region a configuration could name (SPO-Xpeerlink-SEC-206). Still possible: a private address, a name that resolves to an internal host, a relay of the peer's choice. The older `party connect` makes the same check since 2026-12-22 | fixed for the link; the rest is T12 |
| S3 | minor | Wallet proof revokes | A peer that offered a proof of its own key could revoke that key for ever new devices, or offer ever new keys. Each revoke was a new entry, kept for as long as a binding can live, in a record that is read and written whole. PM7 said that this was bounded. | `app/parties/revokes.go:165`; `TestReviewRevokesOfAPeersOwnKeyDoNotGrowTheRecord`: 42,743 to 99,543 bytes with 400 more revokes before the fix | Of the revokes by keys that no recorded proof names, the newest 256 are kept. The revoke of a recorded proof is never dropped | fixed |
| S4 | minor | Audit log | Refused envelopes of one sender are coalesced, accepted ones are not. A revoke that changes nothing, a repeated offer or a question each adds a security event, so about 8,200 envelopes push the operator's whole history out of the log. SPO-Xparty-INV-023 rules this out for refused envelopes only. The replay log does not stop it: its 512 places for a sender are freed at the expiry the sender chose. The flood is visible, and nothing decides from the log. | `app/multisig/mail.go:480`, `:549`, `app/parties/events.go:101`; `TestReviewAcceptedMessagesDoNotFloodTheAuditLog` is skipped and fails without the skip: 40 events from 40 envelopes | Give each sender a share: when the log is full, drop the oldest event caused by the sender with the most, and never one of the operator's own. This changes what INV-023 says, so it was not done here | fixed: shares for each sender, SPO-Xparty-INV-023; the test runs |
| S5 | minor | Text of a message | Only the start of a line had the bar. A line padded with spaces was broken by the terminal, and the next row looked like a line of the program ("bob is online"). The blank braille character could pad as well. | `adapters/cli/mail_box.go:92`; `TestReviewANoteCannotStartARowWithoutTheBar` failed before the fix | Rows are broken at 72 columns, each with its bar; padding is dropped from the one-line preview; U+2800 is shown as an escape. A terminal narrower than 80 columns still breaks rows itself | fixed |
| S6 | minor | Cost of an envelope | Every envelope, a refused or unreadable one included, is one commit. For a workspace in a bucket a commit uploads the whole sealed file, so one peer can keep the link and the bucket busy and delay the operator's own changes. | `app/parties/events.go:173`, `app/workstate/workstate.go` (`Publish`); read only | Limit envelopes for each peer, as handshakes are; collect noise in memory and store it with the next real change or every few minutes | fixed for one session: batches (SPO-Xstate-INV-011) and shares for each peer (SPO-Xmail-SEC-020). The counts are in memory, so a new session starts them anew |
| S7 | note | Peer link, slow reader | `Send` waits up to 30 s for each 16 KiB, so a peer that reads slowly holds the delivery of an envelope for up to half an hour, past the acknowledgement limit. Only deliveries to that peer wait; a revocation or the end of the session stops it. | `adapters/peerlink/conn.go:126`, `:261`; read only | One deadline for the whole envelope | **fixed** (2026-12-22): two minutes for a whole frame and for `Send`; an answer to a slow reader no longer holds the loop that serves the others (SPO-Xpeerlink-OUT-206) |
| S8 | note | Peer link, handshakes | The 16 handshake places are shared, and one peer may take 6 at once. Three peers that never finish can keep others from connecting *to* this device; it still dials them. | `adapters/peerlink/link.go:104`, `:398`; read only | Two places for each peer | **fixed** (2026-12-22): two places for each peer (SPO-Xpeerlink-SEC-207) |
| S9 | note | State in a bucket, sweep | A writer that opens the state deletes every sealed copy that the pointer does not name. A computer with a record of the newest state refuses an older one first, and a copy of a later claim is noticed. A computer that never saw the workspace (S-ST2) cannot notice an older pointer of the *same* claim, and would delete the newer copy. That needs both the pointer and its old copy to have been put back. | `app/workstate/workstate.go:462`, `domain/wsstate/wsstate.go:92`; read only | No sweep on the first open of a computer without a record, unless `store attach --head` was used | reduced: SPO-Xstate-INV-009; `TestAPointerPutBackWithItsCopyCostsNoCopy`. What a commit itself replaced is still deleted at once, and a computer with an older record deletes after 7 days |
| S10 | note | State in a bucket, conditional writes | The test that the bucket honours conditions runs when a workspace is moved there and not again. A bucket that stops honouring them, or lies, lets two writers replace each other's state. Each computer notices only when the state it is given does not contain the one it remembers. | `adapters/objstate/objstate.go` (`Prepare`); read only | Accept: the operator of the bucket can always withhold or replace the state. Run the test again with `store verify` | fixed as far as it can be: tried at attach and at every claim (SPO-Xstate-PRE-006). A bucket that lies only sometimes is not found |
| S11 | note | Service unit | The example had `ProtectSystem=full` and few other limits, and it was not run on a host (PM5). | `tools/systemd/spo-serve.service` | `ProtectSystem=strict` and the usual sandbox lines | fixed: the unit of `tools/systemd/` (strict file system, state directory, no devices, system call filter, `MemoryDenyWriteExecute`, address families, capabilities only for the drop to the service account); checked with `systemd-analyze verify` and `security --offline` only. That it was never started on a host stays open as PM5 |
| S12 | note | Peer link, shared secret | All peers of a device get the same pre-shared key, and nothing replaces it after a revocation (T4). With it a former peer cannot pose as anybody or read a connection: that needs a node private key. | `adapters/tailcat/peertunnel/peertunnel.go` (`pskRef`); read only | Replace it, with new cards, when a party is revoked | **closed by a command** (2026-12-22): `party card export --new-address` replaces the key with the address, and `party revoke` names it. It is not replaced by itself, see T4 |

## Checked and found sound in round two

By reading, with the existing tests, unless a test is named.

**Admission.**

* No engine listens without a list: the loop waits while there is nobody to admit, the tunnel refuses an empty list, and the listener always adds a key that nobody holds, because tailcat takes an empty list as "everybody".
* After the tunnel, the key must be of a party in the roster, and the first frame must be a sealed Hello from exactly that party that names both node keys of this tunnel. The dialler's Hello goes into the replay log and the answer names the message it answers, so neither can be replayed or moved to another connection.
* A revocation ends the connection and drops its queued envelopes. In the at most 5 s before another process's revocation is seen, an envelope can still arrive, but its handler reads the registry again and refuses it.
* The key a device dials under is HKDF-SHA256 of its node private key with a label of its own and the peer's listen key. A peer learns only the public key, and it differs for every peer and direction. One process cannot run two engines under one key, and two processes in one workspace directory exclude each other. Two computers with copies of a workspace are not excluded (T11).

**Delivery.** An acknowledgement counts only for an envelope sent on that connection, and one that was not asked for ends the connection. Lengths are checked before memory is taken, and four envelopes of 1 MiB can wait for each peer. A peer can still acknowledge and throw away (PM8).

**Cards.** A card is bounded, parsed strictly, sealed for this device and signed by an enrolled party, and it can change only that party's own link. An older card, or a dial key that another party has, is refused. The address is never shown.

**Mail and service mode.**

* No path from a session or the service approves, signs or submits. An envelope of a peer can queue only a refusal, which signs nothing.
* An answer or a request of a cold key is marked when it is queued, by the role and the role history, and a history that cannot be read counts as cold. The mark is checked again before every send: delivery, retry and the hand-over after a rotation. Only a file takes such an item. No path around this was found.
* Every type of message is checked against the role and the scope of its sender, inside the transaction that records it. An identity that was rotated away is refused.
* An offered proof waits for the operator. A revoke needs the signature of the wallet key itself, whoever delivers it, and an older binding offered after it is refused.
* PM6 is as described in the register.

**State in a bucket.**

* Only the sealed file, the pointer and the lease are uploaded. The pointer and the lease name ids, counters, sizes, a hash and the label the operator chose. The working copy is sealed, in a directory of mode 0700 that is removed at the end, or by the next command after a crash.
* The lease alone is not trusted: each change is conditional on the pointer as it was read and on this writer's claim, so a paused writer or a wrong clock cannot store over a later one. A change whose outcome is unknown is looked up, and otherwise reported as unknown; the handle takes no further change.
* Leftovers are deleted only after the copy was unlocked, verified and found not older than the record of this computer (S9 says what was added since).
* A move never leaves fewer than one complete copy, and it says so when two may be in use.
* The location in `spo.toml` is not used when another user could have written the file. Credentials come from the environment and are never written to `spo.toml`. No credential was found in an error text.

**Boundaries.** The new packages keep to the import rules, with and without the `plainlayout` tag.

## Not reviewed in round two

* Real networks, buckets and systemd; how tailcat's own code treats hostile packets.
* The terminal interface, and the changes made to it, to the end-to-end tests and to tailcat 0.8.0 at the same time by others. After the move to 0.8.0, S2 must be looked at again: the check reads the fields that an address of 0.7.0 can carry.
* ADR 0005. The S3 client below the state and the lease was not read again after round one, and the lease was read but not tested with an attack of its own.
* The flows that only `party serve` and `party connect` use.

# Round three: holder peers and the session in the TUI

A third review, of [ADR 0017](../explanation/adr/0017-holder-peers.md) as built, of the peer session inside the TUI, and of the rule that a card may name a relay on the loopback when the operator's own `derp_map_url` is there. It covers the tree at `bea99e2c`. The reviewer did not write the code. It was read, and tested in process with the stand-in link and an in-process DERP server. Nothing ran between two machines.

## Findings of round three

No finding is critical or major. None makes "held" read as "delivered", carries something for a pool cold key, or gives an item a second effect. An enrolled party is the attacker in every row.

| Id | Severity | Area | What can happen | State | Test |
| --- | --- | --- | --- | --- | --- |
| U1 | minor | Holder, outbox of the recipient | A sender and a holder together hand over envelopes that the recipient refuses. A refused envelope leaves no entry in the replay log, and each one queued a receipt that waits for 7 days in one record that is rewritten whole. Only the answers of a holder had a limit. | **fixed**: at most 64 answers and 64 receipts wait for one party (SPO-Xmail-INV-024). Over that the sender goes on reading "held". | `TestReviewReceiptsOfOnePeerAreBounded` (80 receipts from 80 envelopes before the fix) |
| U2 | minor | Holder, room | A receipt that goes back through a holder counts as one of the 32 envelopes its sender may have there. A party that stays away, or declines what the holder brings, fills that room with receipts for 7 days, and mail of the victim to everybody else finds none at that holder. The mail still goes directly. | **fixed**: the room of a sender is shared out among the parties it may have mail held for (SPO-Xmail-INV-026) | `TestReviewOnePeerCannotUseUpTheRoomForTheOthers`, `TestHoldLimits`, `TestHoldShareOfEachRecipient` |
| U3 | minor | TUI, text of a message | The rows of a message are broken at 72 columns, but the TUI draws from 40 on. In a narrower window it broke the rows again, without the bar, and the peer chose what the next row said. | **fixed**: the text is laid out for the width the terminal reports (SPO-Xmail-SEC-005) | `TestReviewANoteInANarrowTerminalKeepsTheBar` |
| U4 | minor | TUI, activity list and the lines under a list | A long line was broken at the edge and went on in the first column, so a text of a peer could make a row that looks like an event ("08:00:00 carl is online"). It could not move the focus or answer a question. | **fixed**: every further row is set in (SPO-Xmail-SEC-013) | `TestReviewALongPeerTextCannotStartARow` |
| U5 | note | Holder, audit log | An envelope that a holder brings again is recorded as `envelope-refused` of the party that signed it, not of the holder. A holder can so raise that counter of an honest party, and an item that came directly first does it in normal use. It is one entry with a count, and nothing decides from it. | **fixed**: a repeat from a holder is logged against the holder, and any other refusal names it (SPO-Xmail-INV-027) | `TestReviewRefusalsOfWhatAHolderBrings` |
| U6 | note | Holder, cost | A handover that is refused before its inside is handled (no grant, a wrong name, a broken envelope) is not in the replay log, so each repeat is a commit. This is S6 again. | **bounded**, PM10: such a handover counts as one that changes nothing, so the holder's share holds (32 at once, one more every 2 minutes; SPO-Xmail-SEC-020). The replay log would not help: a holder seals a new message for each handover. | `TestAPeerHasAShare` |

## Checked and found sound in round three

By reading, with the existing tests, unless a test is named.

**The holder.**

* **Delivered.** Only a receipt sealed by the recipient of that very item, an answer to it or a direct acknowledgement sets it. A holder's answer counts only for an envelope that this device may give it, by hash.
* **What is carried.** The list is checked by the sender when it chooses and again before it sends, and by the recipient on the verified type. An envelope inside an envelope inside another is refused. What is inside is handled as something from a network, so a request for a cold key is refused also when a hostile sender gives one to a holder. The holder cannot see the type, so it can be made to carry such an envelope, but not to have it accepted.
* **Three yeses.** Each device enforces its own. Terms are signed, count only for the party that signed them, and an older serial is ignored. A revoked identity cannot be enrolled again, and a new identity starts without grants, so terms of an old one cannot come back.
* **The end of a grant.** Revocation and rotation delete what is held in their own transaction, and the book is filtered by the registry at every read.
* **Once.** The same envelope from eight connections at once has one entry and one receipt, and 40 envelopes at once leave 32 held (`TestReviewHoldUnderConcurrency`, with the race detector).
* **Time.** An end that overflows is refused or cut to 30 days (`TestReviewHoldTimeThatOverflows`).
* **A crash.** The held envelope and the answer are one transaction. The effect of a handover and its receipt are two: after a crash between them the holder brings it again, and the repeat gets the receipt.
* **A stolen holder device** shows, once its workspace is opened, who writes to whom, when and how much, and sealed envelopes. It has no key to open one (PM15, PM16).
* **Off by default.** Without a grant nothing is given, held or taken. A peer can still make this device keep its terms: one record for each peer, of at most 128 fingerprints.

**The session in the TUI.** An event changes only the lists, the status line and the activity list. An approval names the request that was reviewed. Drawing a list only reads the store, and no provider is asked. A command that may not run beside a session is refused before anything is asked. A session that ends waits for the command that has the workspace.

**A relay on the loopback.** The setting comes from `spo.toml` alone, and the same value is used at the import and before every dial, for a card stored earlier too (`TestReviewALoopbackRelayIsJudgedTheSameAtImportAndDial`). An empty, malformed or host-less URL, and one with `localhost` as a user name or as part of another name, is not the loopback (`TestOwnMapOnLoopback`). The certificate rule stands in both cases. As the spec says, a host name is not resolved, so a name that leads to 127.0.0.1 passes the check; the certificate is still verified. The address format of tailcat 0.8.0, left open in round two, adds a flag for the handshake and nothing about the relay that the check misses.

## Verdict on ADR 0017

From the view of security it can move from "proposed" to "accepted", with U2 taken as a known limit or closed first. The holder is safe to leave in a release, off by default. Neither says that it works in the field: it has not run between three machines (PM14), and that should happen before it is recommended to operators.

*2026-12-22: accepted; U2 is closed.*

## Not reviewed in round three

* Real networks and three machines.
* The areas that others changed at the same time: the workspace in a bucket and the shares of the audit log, the pool registration and its review output, `spo init`, the cards, `spo lost` and the idle lock of the TUI.
* Output of commands other than the messages, in a narrow TUI: a long line of theirs is still broken at the edge without a mark.

# Round four: one-card meeting, turns on a bucket, and the co-owner registration

A fourth review, of three pieces of work that were merged after round three: the open card and the dial key that both ends compute (A), a session that takes turns on a workspace in a bucket (B), and the registration of a pool with a co-owner (C). It covers the tree at `4e5f9409`. The reviewer did not write the code. It was read, and tested in process with the S3 stand-in and an in-process DERP server. Nothing ran between two machines or against a real bucket.

## Findings of round four

No finding is critical or major. In none of them can a peer connect, sign, or make this device sign.

| Id | Severity | Area | What can happen | State | Test |
| --- | --- | --- | --- | --- | --- |
| V1 | minor | B, audit log | S4 again, for one kind. An answer for a slot that is filled already was recorded as `response-acknowledged`, an entry of the operator's own, a new one each time and not counted as idle mail. An assigned co-signer could push the operator's 8,192 entries out with fresh valid answers. The test that classifies every kind did not see how the code writes this one. | **fixed**: it counts to the peer, repeats are one entry with a count, and such answers (and a request that was answered already) use up the small share of SPO-Xmail-SEC-020. The test reads that form too (SPO-Xparty-INV-023) | `TestEveryKindOfEventIsClassified`, `TestAPeerHasAShare`, and "a second valid response is acknowledged without effect" in `TestPRE005RefusalsAndTheRest` |
| V2 | minor | B, acknowledgement | A turn that only read (an envelope that came again) waited for its batch only when a change was noted in it. Between the commit in the working copy and that note there is a gap, in which the repeat was acknowledged on the strength of a first one that was not in the bucket. If the upload then failed, the sender had "delivered" for something that was lost. | **fixed**: it waits as long as anybody else is in the batch (SPO-Xstate-INV-011) | `TestATurnThatReadAnUnreportedWriteWaitsForIt` |
| V3 | minor | B, what is sent | After a batch whose upload failed, `Settled` said yes until the next look. An outbox item read from the failed batch a moment before could leave for a peer, although the workspace never held it. | **fixed**: nothing is settled until the stored state was taken over. Residual: an item read before the failure and sent after the takeover, which needs the sender to stall between its read and its send for as long as a fetch from the bucket takes | `TestNothingIsSettledAfterAFailedBatch` |
| V4 | minor | A, sealed card | The sealed envelope in a card file did not have to be of the party whose identity the file shows. An enrolled party could wrap another party's genuine card in its own file: the operator who enrolls "Alice" links Carol, and the command names Carol. The address was Carol's own, so nobody was impersonated. | **fixed**: refused (SPO-Xpeerlink-INV-207) | `TestLinkCardRefusals` |
| V5 | minor | C, witness file | `pool witness sign`, the one question a cold key is asked, printed its warnings only above the whole transaction. A coordinator who adds a few hundred outputs moves them out of sight. A relay name or URL with many spaces could wrap into what looks like a row of its own. The anchor of a vote was left out, and the metadata was a hash that nobody compared with the metadata in the file. | **fixed**: the warnings are named again right above the question, such text is quoted, the anchor and the metadata are shown, and metadata that the body does not name is refused (SPO-Xparty-SEC-201) | `TestWitnessFileKeepsTheWarningsAtTheQuestion`, `TestTheMetadataOfAWitnessFileIsShown` |
| V6 | note | A, tests | Since the signed card, the cases of `TestLinkCardRefusals` for a dishonest card (a dial key of another party, an address of another) were refused for the hash of the envelope and no longer reached the checks they are for. The checks were in order. | **fixed**: the test uses the first form of the file and fails when the file is the reason | `TestLinkCardRefusals` |
| V7 | note | A, theft of a node key | Who has the node key of a device can compute the key under which each peer dials it, and the keys it dials under. Before, only the second. He passes the tunnel in either name and is stopped at the Hello, which the identity signs, but he uses up handshakes of that name and can displace the real dialler. `party rotate` keeps the node key, so this outlives a new identity. | **closed** (2026-12-22), T13: `party rotate --tailcat` replaces the node key, the shared key and the address, and the peers' acceptance ends the old key there (SPO-Xpeerlink-INV-208). Until a peer accepts, the old key still passes that peer's tunnel up to the Hello | `TestANewNodeKeyEndsTheOldOne`, `TestReviewADialKeyAloneAdmitsNobody` (the thief is refused and nobody appears online) |
| V8 | note | A, open card | Who holds an open card, and is not enrolled, learns the relay region and the node key, and so can ask the relay whether the device is connected and follow it over time. The pre-shared key is no longer a second secret against somebody who records the traffic and later breaks X25519. He cannot finish a handshake, and takes none of the 16 slots. | **open by design**, T4. Said in SPO-Xpeerlink-OUT-205; `--for` avoids it. | `TestPeerLinkThreePeersAStrangerAndARevocation` (a stranger with the address) |
| V9 | note | A, upgrade | A card taken in before the change holds the old dial key. After the update the pair does not connect until both have new cards. It fails closed. | **closed** (2026-12-22): the line for the release notes is in the [handoff](./handoff.md) | none; it is a text |
| V10 | note | A, stake keys | `workspace import` takes a public stake key without the typed groups. It is right for the operator's own directory. A directory that a co-owner gave is not that, and the command cannot tell. `pool import` is no exception in practice: it stores a stake key only together with its secret key. | **closed** (2026-12-22): the import names each public stake key that came without its secret key, before it asks and after it is done, and the help says that a co-owner's key comes by `stake import-key` (SPO-Xmulti-SEC-005) | `TestImportWarnsOfAPublicStakeKeyAlone` |
| V11 | note | B, how long a turn is | Checking a request reads the chain inside the turn, so a slow provider keeps the lease for up to 90 s, and a Hello, which must be recorded, waits for a turn but has 15 s. While another command has the workspace no peer can connect. Hellos are outside the shares of SPO-Xmail-SEC-020 (6 at once, one more every 5 s for each peer). Nothing is lost. | **open**, S-ST6 | none; read only |

## Checked and found sound in round four

By reading, with the existing tests, unless a test is named.

**A. The dial key.**

* **The derivation.** X25519 of the two node keys, through HKDF-SHA256 with a domain word and both public keys, the dialler's first. A key of low order is refused by the library and tested. The two directions and any two pairs have different keys. Using the node key for this and for the tunnel is safe: only a hash of the shared secret leaves the function, under a word the tunnel does not use. A second spelling of a public key (the unused top bit) gives another derived key.
* **What the listener gains.** It can compute the key its peer dials it under. That key opens the listener's own door and no other, so it can neither reach a third party with it nor send a connection back to the peer.
* **Admission.** A dial key only selects which party has to prove itself. The Hello must be sealed and signed by exactly that party, name both tunnel keys, be at most 5 minutes old and be new; the answer names the question. A party that is not enrolled is refused at that step even with the right key (`TestReviewADialKeyAloneAdmitsNobody`).
* **The card.** Bounded, parsed strictly, and the signature covers the bytes that are parsed. An older card does not replace a newer one, a revoked or rotated identity is no peer, and the old form of the file has no unsealed address to forge. A stake key in a card is only listed; it enters with `stake import-key` and the typed groups. A wallet proof is checked for the device in the card. The four groups that `party card export --stake-key` prints are 80 bits beside the full address, on the screen of the key's owner; the importer is not shown them.
* **`party rotate --tailcat`** adds a node key where there was none and cannot change one, here or at the peer.

**B. Turns.**

* **Fencing.** A writer claims the pointer before it reads, and every change of it is conditional on the version it read. A writer that was displaced fails there, whatever its clock says. A crash at any step leaves the old state or the new one. An upload of unknown outcome is reported as failed and nothing is built on it.
* **Taking over a state.** The copy is opened and verified as at any open, for the same workspace and keys, and must contain the head this computer saw last. Whoever controls the bucket can withhold a state, not give back an older one, except to a computer that never saw the workspace (S-ST2) or whose own head record was deleted.
* **Once.** The replay log is in the same sealed copy as the effects, so the two cannot come apart.
* **Quotas in memory.** A restart gives a peer its burst again. No way was found for a peer to force one.
* **Fairness.** A batch ends after 1 s or 64 changes, and after 15 s others have 6 s, longer than a waiting writer needs to notice. A flooding peer delays the operator's command; it cannot starve it.

**C. The registration.**

* **The body.** Decoded whole or refused: an unknown key or certificate, a repeated key, an indefinite length, a trailing byte. The hash that is signed is of the bytes that were decoded. A mint, a proposal, a script, a datum, collateral and reference inputs are refused before a question, over the network and by file, so none can be missing from the warnings.
* **Not yet checked.** Such a request can be neither reviewed nor approved. The limits are applied where it is stored, so one coordinator cannot crowd out another. The later check reads everything again, the end of the validity included.
* **The time of a slot.** Slots of the Byron era have their own length, taken from the Byron genesis or the node. Without them there is no time, not a wrong one.
* **`pool witness assign`.** Only an open slot of an owner, never of the cold key or the payer. The transaction stays the same, so it cannot change what was agreed. The answer of the party that was asked before fills nothing. The log names both.
* **The cold key.** A slot that nobody holds is `by-file` for every transport. A request for one is refused when it is made, when it leaves, by a holder and on arrival. By file it needs the operator to name `POOL.node`.
* **`--first-registration`** answers only "no source could say". A source that says "registered", or a descriptor that does, refuses it, and `--allow-unverified` does not stand in for it.

**The exemption for test relays** is in `_test.go` files and in `test/netguard`, which no production package imports. It lets a test reach relays of its own process and refuses everything else.

## Verdict on the dial key and the open card

Both are safe to release as they are; the fixes of this round change neither. The change of the key adds no way to connect: it always took the signed Hello as well, and it still does. The open card gives up some privacy (V8), not access; two operators who are enrolled with each other already can use `--for`. V9 belongs in the release notes; its text is in the [handoff](./handoff.md).

## Not reviewed in round four

* Real networks, a real bucket, two computers with different clocks.
* The library's own handshake code, beyond how it is called.
* The construction of the registration certificate and its fee, and the wording of the guides.
* A party that its operator names `local` or `external`: these words mean something else to `pool witness assign`.

# Round five: checkpoints, the relay, shared wallets, hosts, the TUI and the release

A fifth review, of work that nobody but its authors had looked at: signed checkpoints for a workspace in a bucket (A), a second security key and the unlock (B), `spo relay` (C), collected signatures and shared wallets (D), the hosts an operator chooses and offline mode (E), the lock, next steps and peer text in the TUI (F), and the release files and services (G). It covers the tree at `b5ff1746`. The reviewer did not write the code. It was read, and what is marked as a test was run in process. Nothing ran on a real network, bucket, security key or service manager.

## Findings of round five

No finding is critical. The one high finding is fixed.

| Id | Severity | Area | What can happen | State | Test |
| --- | --- | --- | --- | --- | --- |
| W1 | high | D, shared wallet | The review of a witness file named the script in the file as "the SHARED WALLET" that is spent, and left out of its warnings every output that goes to the address of that script. The signature does not cover the script. Bob, in a 2 of 3 wallet with Alice, builds a payment of everything to the address of a 1 of 2 script that he and Alice's key are in, puts that script in the file, and asks. Alice reads that a shared wallet she is a member of is spent and 5 ADA go out; the 900 ADA that leave stand only in the list of outputs, under the address that was just called the shared wallet. She signs, Bob puts the right script in and sends it. Nor did the warnings give the fee, which can burn the wallet, or the tokens in an output. With no script in the file nothing pointed to the shared wallet at all. | **fixed**: each script is compared with the shared wallets of the workspace, a strange one is named first and again at the question, and every output with its tokens and the fee are said (SPO-Xparty-SEC-303). Since the merge only a script of a wallet of the workspace is called a shared wallet anywhere in the review. The residual, WP7 (which address is spent), was closed after round six | `TestAWitnessFileCannotPassOffAnotherScript`, `TestAWitnessFileWithAnotherScriptIsNotTheSharedWallet`, `TestJourneySharedWalletPayment` |
| W2 | medium | A, before the unlock | Whoever controls the bucket gives a file with one huge value where a short one belongs (a MAC, a salt, the policy). It was copied into memory whole, many times, before anything was authenticated: a policy of 48 MiB led to 2.9 GiB of allocations in total (the peak was not measured), and a file may have 1 GiB. A session that takes the state over can run out of memory, and so can each new start. The value is not accepted as anything. | **fixed**: values and rows read before the unlock are bounded (SPO-Xstate-SEC-008). Residual, S-ST7: after the unlock the records and the audit chain are read without that bound | `TestAHugeValueIsNotReadBeforeTheUnlock`, `TestManySlotsAreNotReadBeforeTheUnlock` |
| W3 | low | C and E, plain http | "http to this computer only" took any name under `.localhost`, `localhost.`, `127.1` and `0.0.0.0`. A system resolver may ask the network for such a name, and whoever answers chooses the relay map, the parameters document or the IPFS gateway. Only an operator who wrote such a name is affected. | **fixed**: `localhost` or a loopback address in its usual form, in every setting and in `spo provider set` (SPO-Xhosts-IF-001) | `TestPlainHTTPIsForThisComputerOnly`, `TestTheMapComesOverHTTPS`, `TestHostSettings` |
| W4 | low | B, `spo lost --peer` | The page printed each pool of the peer's scope as the hexadecimal form of the text `pool1...`. The command it tells the operator to type is refused, on the day it is needed. | **fixed** | `TestThePageForALostPeerNamesItsPools` |
| W5 | note | A, `--accept-rollback` | The refused checkpoint is deleted without a condition on its version. One that another computer stored between the check and the deletion would be lost. That computer must have written while this one held the lease, or by hand. The loss is of a protection that the operator is told to renew. | **waived**: the S3 client has no conditional delete, and not every service offers one | none; read only |
| W6 | note | C, relay | A stranger with nine or more source addresses, or IPv6 networks, can hold the 1,024 connections of a relay for as long as it opens new ones: each is cut before a login after seconds, and the limit is counted before the pass is known. Members who are connected stay; one who comes anew is refused. | **open**, T14 | none; read only |
| W7 | note | G, release workflow | `validate-nix.yml` left the job's GitHub token in the checkout, and the job that publishes has `contents: write`. Every later step, the Nix installer among them, could read it. Those steps are pinned or are of this repository. | **fixed**: `persist-credentials: false` in every checkout | none |
| W8 | note | F, next steps | SPO-Xmail-SEC-016 leaves out lines with a bar or a double quote, where a peer's words are. An error text of a chain provider is shown as prose, without either, so a provider can have a command of the closed list offered. It opens a form and runs nothing. | **waived**: the closed list is the protection, and it holds | none; read only |

## Checked and found sound in round five

By reading, with the existing tests, unless a test is named.

**A. Checkpoints.**

* **Containment before the unlock** is a comparison only. The schema is compared with the expected one first, so no view or trigger of the file runs. The answer leads to a refusal, or to an open that authenticates the same private copy. It never moves the computer's own record. The bucket learns whether the open went on, which it sees anyway.
* **Rollback of state and checkpoint together** is refused by a computer with a record or with `--head`, and is the waived limit S-ST2 for one without. A checkpoint by another key is said to be of an unknown key and protects nothing; `--pin` refuses it. A cut or oversized pointer, checkpoint or copy is refused by its size or its hash.
* **Take-over.** `--accept-rollback` is not carried into the turns of a session, so a later rollback is refused.

**B. The second key and the unlock.** An authenticator that has a slot, or is the recovery one, is refused before a credential is made on it. Both ways to enrol refuse a credential that can be synchronised. A slot is removed only by a rotation with the current recovery credential, and never the last one of its kind. `unlock-check` compares with the credential of the open workspace or opens the file; every failure keeps the lock.

**C. The relay.**

* **Admission.** Without an answer from the gate nobody is admitted, and the fallback of the server that admits is off. A file that is damaged or half written leaves the list as it was, and the log says so: a removal that was written badly has not happened. A removed key loses its connections at the next look, at most 3 s later.
* **What a stranger gets.** Before a login, a handshake and a limited time. The STUN answer is about as long as the question, so there is no amplification worth having.
* **The certificate hash** ties the address to one key, host name and period of validity, under TLS 1.3, in place of a public authority. It is part of the address and there is no form without it.
* **No fallback.** With `[tailcat] relay` no map is read. An address of a peer at another relay is an error.

**D. Signatures.** The body is decoded whole or refused, the network and the metadata hash are checked, and an input that a script guards is refused over a session. A certificate, a withdrawal or a mint cannot be missing from the review. The slot of a cold key or a paying key is never assigned, queued or sent. A stake key signs over a session only a request that was shown and approved, and the scope is checked again then.

**E. Hosts.** In offline mode no chain or web reader is wired, and the link refuses where the tunnel would be built. Every client bounds the answer, and follows no redirect, or a few that stay on `https`; Koios' stay on the same host. A host that a chain record names may lead to an address in the operator's own network: the request is a plain `https` GET without credentials, and the answer must have the hash of the record. The party registry loads old records without the newer rules; what a peer may do is judged by its record at each use, and any change is checked, so a peer gains nothing. `EnsureLinkKeys` looks again inside the transaction that writes.

**F. The TUI.** Keys and pastes go to the lock first, the first key after a computer slept included. What a peer writes is behind a bar or in quotes, row by row, and everything drawn is stripped of control sequences.

**G. Release and services.** Actions are pinned by commit. No title, branch or tag name is put into a script as text; the tag comes by the environment and is checked for its characters. Pull requests have a read-only token. In the systemd unit and the launchd file the passphrase goes through a pipe, not through a file, an argument or the environment.

## Not reviewed in round five

* Real networks, buckets, security keys, and the services started by systemd or launchd.
* The code of the DERP server and of the tunnel beyond how they are called.
* What was merged at the same time: the renewal of proofs, shares at a holder, `outbox remove`, the new node key of `party rotate --tailcat`, and several approvals in one unlock. Round six covers them.
* The wording of the guides. (Round nine covers the construction of the transactions.)

# Round six: the new node key, withdrawn proofs, holders, the outbox and several approvals

A sixth review, of the work that round five names as not reviewed: the new node key of `party rotate --tailcat` and its acceptance (A), renewal and withdrawal of wallet proofs (B), shares and padding at a holder (C), `outbox remove` (D), several approvals in one unlock (E), and how these were merged (F). It covers the tree at `607b245d`. The reviewer did not write the code. It was read, and what is marked as a test was run in process. Nothing ran between two machines.

## Findings of round six

No finding is critical or high.

| Id | Severity | Area | What can happen | State | Test |
| --- | --- | --- | --- | --- | --- |
| X1 | medium | A, the announced address | Only the envelope vouched for the address in a rotation announcement, and the identity that is replaced seals it. Every peer has the same statement. Whoever stole the old identity key and gets the statement from one peer sends Carol the genuine statement with an address of his choice: the right node key at his own relay, or a wrong shared key. It takes the place of the genuine announcement, the groups Carol types are right, and her link to the party goes through the thief's relay, which sees when and how much, or goes nowhere. He cannot pose as the party. | **fixed**: the new identity signs the address (SPO-Xparty-SEC-860). The announcement with an address has a new form; a device that knows only the form before refuses it, and is enrolled anew or updated | `TestReviewTheAddressOfARotationIsTheNewIdentitys` |
| X2 | low | A, a second announcement | One announcement of a party waits at a time. Whoever has the old key sends one for an identity of his own after the genuine one. The groups do not match and nothing changes, but the genuine announcement is gone, and the same envelope again is a repeat. The operator was told only that the announcement is "not theirs". | **fixed** as far as it goes: the receiver sees that two identities were announced, and is told to revoke and enroll from scratch (SPO-Xparty-SEC-861). Residual, T15 | `TestReviewTwoAnnouncementsForTwoIdentities` |
| X3 | medium | D, `outbox remove` | A removal and a send that ran at once were both believed. A signature on its way to the coordinator, to a holder or into a file was "withdrawn", its request waited for a decision again, and then the outbox said "delivered". The operator who refuses the request believes that no signature left. A signing request that was removed while a holder or a file got it read "it was not sent", and the signer was never told; the same when the acknowledgement of a direct send was lost. | **fixed**: the outbox records that an item is leaving before it leaves, in one transaction with the check that it still waits (SPO-Xmail-INV-860) | `TestReviewAnAnswerOnItsWayIsNotTakenBack`, `TestMailRequestTakenOutWhileItIsSent` |
| X4 | low | B, revoke by the device | A peer that sends an ever newer revoke for its own proof had each one told as "ends the wallet proof", an important event, and none counted as mail that changes nothing (SPO-Xmail-SEC-020). The limits for each sender hold, so it is noise in the log and the inbox. | **fixed**: only the revoke that ends the proof says so | `TestDeviceRevokesItsOwnProofs` |
| X5 | note | C, order | A holder can hand over the notice that a request is withdrawn before the request itself. The notice is refused, as nothing is there to withdraw, and the request then waits as if it held. The coordinator takes no answer to it. | **waived**: ADR 0017 and SPO-Xmail-SEC-008 say that a holder can reorder; a signature given to such a request is refused | none; read only |
| X6 | note | C, shares | Each recipient has an equal share of a sender's 32 places at a holder, one at least. With mail for more than 32 recipients the last ones have no place. | **waived**: the mail still goes directly, and groups are far smaller | none; read only |
| X7 | low | G, the cheap key derivation of the tests | Test binaries lower the Argon2id floor through `go:linkname` (`test/cheapkdf`, added after this round's base). The rule that no other code may do so had two gaps: a directive on the first line of a file, before the package clause, and an assembly file. Each, put in a package that a program imports, lowered the floor of the built program while both tests of `internal/archtest` passed. It needs a commit to this repository, and no such code is here. | **fixed**: the scan sees both, no assembly or object file is allowed in the module, and no program may link a package of `test/` (but for the plain store of the `plainlayout` build) or of a `testdata` directory | `TestReviewTheScanForOtherDoorsToTheFloor` |

## Checked and found sound in round six

By reading, with the existing tests, unless a test is named.

**A. The new node key.**

* **Forged and replayed announcements.** A statement needs the signatures of both identities and must come from the one it replaces. After the acceptance the old identity is revoked, so nothing it sends counts. The acceptance compares the typed groups again inside its transaction, so an announcement that came in while the operator typed is refused.
* **An older peer** refuses the form with an address and changes nothing.
* **The address** must lead to the new node key, passes the rules of a card for its relay, and is dropped with a rejection, a newer announcement or a revocation. The keys of this device and of other parties are refused. The errors shown for a bad one quote what the peer chose.
* **Two rotations.** A second one is refused while the announcements of the first are undelivered; a change of the identity meanwhile is found in the transaction.
* **A session that runs.** The command takes the lock of the tunnel before it asks, and again before it writes. A listener that finds another key in the roster starts anew.
* **What the stolen keys can do.** The node key alone reaches the Hello and no further; before it there are 16 handshakes in all, 2 for a peer, 15 seconds each, and nothing is answered. With the identity key as well, the thief is the party until the peer accepts or revokes. On a private relay the old key is admitted until its administrator puts the new pass in, which lets him use the relay, and reach there only peers that have not accepted. Both commands say so.

**B. Proofs.** A revoke by the device is verified under the enrolled key of the sender, with the device in the signed bytes, so nobody else can withdraw a proof. It is kept while the party is enrolled, and checked at enrollment, at an offer, at its acceptance and at a rotation, so a replay brings no proof back. `party list` says who withdrew it. A question for a newer proof makes one entry for each party and starts no work.

**C. Holders.** The filling is inside the seal, has one form for each content, and is taken off before the usual checks. A wrapped message in another, one that comes directly, and one for a cold key are refused. Grants end with an identity. A repeat is recorded against the holder. A receipt counts only from the recipient.

**E. Several approvals.** Each request has its own review, question and credential. What was typed ahead is thrown away right before each question, and the answer without a yes is no. A failure ends the run; what was signed before stays signed and queued, and the rest waits.

**F. The merge.** `Registry.Relink` changes nothing for a party that changed since it was read. `LinkKeys` are made in the transaction that needs them.

**G. The cheap key derivation of the tests.** Tried, and sound apart from X7. `cmd/spo`, built with the release tags and with `plainlayout`, for linux and for darwin/arm64, has no symbol of `test/cheapkdf`; in the linux release build the floor in the data section is 65536 KiB, 3 passes, 1 lane, and new slots get 262144 KiB, 3, 4. Every path that derives a key from a passphrase (slot, factor, cold key) checks the parameters against that floor first. No flag, variable of the environment, setting or build tag changes it, and `-ldflags -X` sets only strings. A built program refuses a workspace made at the cheap cost (`TestTheBuiltProgramRefusesACheapWorkspace`). What stays: whoever can change the source or the build can lower the floor in any case, and a third-party module is not scanned.

**WP7** is closed. The review of a witness file asks the signer's own provider where the inputs are, names an own shared wallet as spent only when an input is there, and says so when the file carries its script and spends nothing of it. Offline, or without an answer, it says that the inputs were not resolved (SPO-Xparty-SEC-862, `TestAWitnessFileSaysWhoseMoneyIsSpent`).

## Not reviewed in round six

* Real networks, a private relay between machines, and three devices with a holder.
* `pool witness` beyond the review of a witness file, which was being changed. (Round nine covers the construction of transactions.)
* The code of the tunnel library, beyond how it is called.

# Round seven: signatures collected by file, one device call and governance documents

A seventh review, of what was merged between `607b245d` and `1e414ead`: `--collect` on every command and the keys that sign by file only (H), witness files in the transfer file (I), one call to a hardware wallet (J), the first lease record of a bucket (K), `spo node-keys` (L), the author signatures of governance documents (M) and `drep register --first-registration` (N). A second part covers what was merged up to `0ee88b1`: gRPC between `spo` programs (O, the review that GRPC-2 of the [concerns register](./go-reference-implementation-concerns.md) asks for), the signing session as an aggregate (P) and the use cases that change how a workspace opens (Q). A third part covers payments of a shared wallet over a session, COL-4 (R). The reviewer did not write the code, but for the changes of round six. It was read; what is marked with a test was run in process, with a stand-in for the device tool.

## Findings of round seven

No finding is critical or high.

| Id | Severity | Area | What can happen | State | Test |
| --- | --- | --- | --- | --- | --- |
| X8 | low | H, the review of a file | The review said "it spends your SHARED WALLET" because the file carried that wallet's script. The script is only the word of whoever made the file. And the look-up of the inputs did not see a shared wallet with a stake part, nor did `offline witness sign` look inputs up. | **fixed**: the text says what the file carries, and inputs are matched for wallets with a stake part too, in all commands that sign a file | `TestAWitnessFileSaysWhoseMoneyIsSpent`; for `offline witness sign` none, read only |
| X9 | medium | J, a peer's request | A device signs with every key of its own that the body names, and the witnesses nobody asked for are dropped (HW-2). A co-signer in scope can ask over a session for the stake key with a body that retires the pool, or, with an unscoped grant, ends a DRep. The device was then made to sign with the pool's cold key or the DRep key as well. The operator sees the retirement in the review and on the device, and the extra witness was not sent, but the cold key signed because a peer on a network asked, which the rules forbid. | **fixed**: for a request over a session only a key that a peer may ask for joins the call (SPO-Xparty-SEC-863) | `TestAPeersRequestPutsNoAuthorityKeyIntoTheCall`, `TestADeviceIsToldThatAPeerAsked` |
| X10 | medium | H, a mint | A file that mints one token under the script of a shared wallet that is not recorded on the signer's computer, and also empties that wallet, was reviewed as a mint "under a policy OF YOURS". The line about the script and its address was left out for a policy. Offline nothing said that the same signature spends. | **fixed**: the review names the addresses of such a script and says that the signature allows spending from there (SPO-Xparty-SEC-864) | `TestWhatWasSlippedInStandsBeforeTheQuestion` |
| X11 | medium | O, what an enrolled peer sends | gRPC answers a call that it refuses by itself (another content type, no host, headers over the limit) before the code that counts calls sees it, and keeps the answer until it is written. A peer that sends such calls and does not read made this side hold 79 MiB for 50 KB sent, up to about 160 MiB for one connection by the library's own bound of 10000 answers. The answers to calls with a used number have no bound at all until the write times out after 30 s. The peer must have passed the hello. The same held for `party serve`, and for the relay's questions for 15 s. | **fixed**: the frames of a connection are counted before gRPC reads them, and one that begins too many calls or sends too many small frames ends (SPO-Xpeerlink-SEC-865). This is also the bound that GRPC-6 asks about | `TestCallsThatGRPCRefusesAreCounted`, `TestFramesAreCounted` |
| X12 | low | O, `party serve` | A connection that ended while its hello was being checked (its lifetime, a revocation) was registered afterwards. It ended a newer connection of the same party and stayed listed as connected. | **fixed** | `TestAConnectionThatEndedDuringItsHelloReplacesNothing` |
| X13 | low | O, `relay check` | A check that gave up at its deadline read the result of a handshake that still ran, without synchronisation. | **fixed** | `TestACheckThatGivesUp`, under the race detector |
| X14 | low | P, writing a session | A session is written only over the version that was read, but every session begins at version 1. One that was discarded and opened again in between had the same number, and the old one was written over it. The commands of one workspace take turns, so no way to reach it was found. | **fixed**: the id and the body are compared too (SPO-Xparty-INV-845) | `TestASessionIsNotWrittenOverItsSuccessor` |
| X15 | medium | R, the grant | To be asked for a shared wallet's payment, a member had to give the proposer `--key-role payment --unscoped`. With a grant for the stake key beside it, this also let the proposer ask that key for withdrawals, deregistration and the choice of a DRep. And it covered every shared wallet of the member's, those with other people too. | **fixed**: a scope names the wallets, and `--unscoped` does not stand for them (SPO-Xparty-SEC-866) | `TestAttackPaymentOfAWalletThatWasNotGranted`, `TestAttackAWalletThatWasNotGrantedIsRefusedWhenItIsKnown` |
| X16 | medium | R, the member's own money | A request could spend the member's own outputs beside one of the wallet's. The review said so, but the rule that one's own money is signed for by file was so avoided by adding a single input. No command builds such a payment. | **fixed**: refused | `TestAttackMoreThanAPaymentOfTheSharedWallet` |
| X17 | low | R, two wallets of one script | A wallet with a stake part and one without, of the same members, have the same script. The first in the list was shown, so money that left one for the other could read as money that comes back. | **fixed**: the whole address is compared | `TestTwoWalletsOfOneScriptAreNotConfused` |
| X18 | low | R, a wallet that changes | The wallets were read once, before the review. One that was removed while the operator read did not void the approval, as SPO-Xparty-SEC-604 says it does. | **fixed**: read again before the signature | `TestASharedWalletIsGrantedByNameAndReadAgainBeforeTheSignature` |

## Checked and found sound in round seven

By reading, with the existing tests.

**H. Collections.** The rule of SPO-Xparty-SEC-600 is applied where a collection is opened, where a slot is given to a party and where a stored one is read. The coordinator that asks peers keeps the strict reader, so no mint and no proposal leaves as a request. A mint is shown only with a script that hashes to its policy, a proposal only when it decodes in full, and a Plutus part only as the guardrails of those proposals. Authority keys sign only when they are named with their ending and the body needs them. A pool's cold key must be named too, but is not checked for need: its witness holds for the shown transaction only.

**I. Witness files in the transfer file.** The id is computed. A signed request must verify, and on import it must match the stored transaction, slot and key. Two requests for one signature are both refused. An attachment that changed while the operator read is not overwritten. Sizes, sections and nesting are counted before anything is decoded.

**J. One device call.** Each witness is checked against its own key, in the order asked. Unrestricted mode is never switched on by the body. For a witness file HW-2 stands as accepted: a DRep key of the same device can sign beside the key that was named, and that witness is deleted.

**K. The lease.** The first record is written only where none is, also on a server that ignores conditional writes. A session tests the conditional writes of the server before it takes its place, and refuses such a server.

**L. `spo node-keys`.** It runs before the command tree, drops the environment but for the credential directory, refuses root, checks the three files as one delivery and writes to a private ramfs directory only.

**M. Governance documents.** No context is downloaded, and what cannot be read is "not verified". A renamed field, one the context does not define and a null are reported as not signed. IRIs cannot carry characters that would forge a line of the signed text. Repeated keys are refused, and the work is bounded.

**N. The first registration.** The operator's word is used only where no source answers, and is refused where one says otherwise. A wrong word costs nothing: the ledger refuses a second registration.

**O. gRPC between programs.** gRPC gets a connection only after the signed hello was verified; before that no byte is read beyond the hello and none is written by the listener. The hello is bound to both node keys and refused on a second connection. Lengths are checked before memory is taken for them. Two calls, each once and with a deadline; the 24 violations of `hostile_test.go` each end the connection. A message with an unknown field, a compressed one and one over 1 MiB are refused. No text of a peer reaches the operator. A call that arrives while the listener leaves waits for its end and holds nothing after it. The proof of `relay check` is bound to the TLS connection and to its purpose; a stranger learns nothing about who is a member. The settings of the client let it dial nothing by itself.

**P. The signing session.** The keys that the body names are compared with the slots at open, before a stored registration goes on and before a party is asked; what cannot be read refuses. A key that the body names as a cold one cannot be in a slot of another role. A witness is verified when it is taken and again before the transaction is assembled. The slot of a paying key is not proven, as SPO-Xparty-SEC-841 says: such a slot is signed by file, after a review.

**Q. How a workspace opens.** Compared line by line with the commands before the move: the same questions in the same order, the same refusals before anything is asked, the secrets destroyed on every way out, a recovery key returned beside an error still delivered, and an unused proof of the recovery key dropped.

**R. A shared wallet pays over a session.** A pool registration's payer and every other payment slot stay by file, at the coordinator and at the signer. The device call for a peer is unchanged: no payment key joins one that it was not asked for. An input that is spent, or an answer of the provider that differs, between review and approval voids the approval; later the ledger refuses the transaction. What the member's device refuses is told to its operator in the session and in the events, with the sender, and never to the sender: that would say which wallets and keys are there. M signatures complete it, a late one is verified and has no effect, and a response to an older request or for another body is refused. Reading a stored collection through the repository applies its rules in the two places that had missed them.

Left open: a member's own provider that lies together with the proposer can have another output of the member's key taken for the wallet's (SPO-Xparty-SEC-604). A request that waits in the outbox when the signatures are complete still goes out, and its answer has no effect.

## Not reviewed in round seven

* gRPC over a real network (GRPC-1), and the code of the gRPC library beyond the server's reading of frames.

* A real device. That it refuses a body when a key is left out is known from the device tool, not tried here.
* Real S3 servers and a host with systemd.
* The canonical form against other signing tools, beyond the vectors in the repository.

## Round eight: the typed signer states and the division of the ports

Two refactors that came after round seven, read as a comparison of the code before and after. Neither was meant to change behaviour, and the question was whether it did.

**Method.** For the signing refactor, every changed line of `app/multisig` (the signer, the coordinator, assignment, withdrawal, rotation) was read beside the method of `domain/signing` that replaced it. For the files that moved (the decoded transaction to `domain/txview`, the required keys and the auxiliary-data check to `domain/signing`, the features to `domain/party/features.go`), the old and the new file were compared after the package names were made the same, so that only what is more than a rename was left to read. For the division of `internal/ports`, the change to the architecture tests and the one use case that was edited by hand were read; the rest was moved by a program and is held by the compiler.

### Findings of round eight

None.

### Checked and found sound in round eight

* **The signer's states** (`signing.Request`). `Claim` is at least as strict as the assignment it replaced: it also refuses a closed request and one that was not reviewed, which the use case had checked just before. `Approve` and `Release` hold only for the claim that made them, as before. `Decline` keeps the body, `Refuse` drops it, as before. `Reopen` has the three conditions `unanswer` had.
* **A notice that a session ended** is matched as before: the transaction id is compared for a submission only, by the use case.
* **The coordinator's record** (`signing.Asked`). `Ask`, `TakeBack`, `Forget`, `Accept`, `Refused`, `NotChecked` and `Void` write the fields the use cases wrote. The request that a not-checked notice settles is named by the notice now, and the line above it refuses a notice that does not name the last request, so it is the same one.
* **Stored bytes.** An empty map of slots is left out of the record as before; the records written by the old code are read by tests (`record-*.json`).
* **The moved files** differ from the old ones by package names, by `Features` and `RequiredKeys` being functions and not methods, and by the aliases of `domain/pool` being written out. `poolops.MaxValidFor` is a constant of its own and a test holds it to the lifetime of a request.
* **The architecture rules** were not weakened by the division. Three are stricter: the start-up helper may not link the shared ports or the key ports; a client of the store may link no port but the two that hold no secret buffer; the shared ports may take the shared kernel only, where a list of fourteen packages stood. The read-only reader may import two more packages; both are interfaces and import nothing that writes.
* **A pool registration** resolves a party's name by a function where it had the registry: the same lookup, and nil as before when there is no registry.

### Not reviewed in round eight

* The 700 files that the division only moved or renamed in: the compiler, the full suite and the architecture tests hold them, no person read them.
* What rounds one to seven list as not reviewed.

### A second reader

A reviewer that had not seen the comparison above read both refactors again, with scripts of its own that set aside package names, imports and comments. It found no change of behaviour, of stored bytes or of a rule. Three remarks, none a regression:

* SPO-Xcustody-INV-007 still named `internal/ports` itself, `strictjson` and `textsafe` as allowed in the start-up helper, where the test now allows `ports/nodeport` alone. **Fixed**: the requirement says what the test holds.
* `readCoord` and `readSigner` returned the record and the result of reading it in one statement, and Go leaves open which of the two is read first. No compiler was seen to read the record first. **Fixed**: the read is a statement of its own.
* The closing notices and the events of voided requests follow the slot number, where they followed Go's map order. No effect.

# Round nine: the transaction builder, the Vault and KMS adapters and the Koios adapter

A ninth review, of what rounds one to seven left out: the construction of transactions on the types of gouroboros (`domain/txbuild`, `adapters/native`, `app/txflow` and the use cases that call it), the Vault and KMS adapters but for `sigv4.go` and `stsweb`, and the Koios adapter but for the parsing of proposals and vote tallies. Four findings came with a test that showed them; each test is now a regression test of the fix.

## Findings of round nine

No finding is critical or high.

| Id | Severity | Area | What can happen | State | Test |
| --- | --- | --- | --- | --- | --- |
| F1 | medium | Protocol parameters | Nothing bounded the parameters a provider, the light-mode document, a `--parameters` file or the transfer file gave. A fee per byte or a fixed fee a thousand times the real one made a transaction pay it, and with `--yes` nobody saw the fee. The 2 ADA warning existed only in the review of a witness file. | **fixed**: the reader the composition wires (`cli.Env.GuardParameters`, called at the end of `wireTo` and after `--parameters`) refuses values outside bounds no network has, naming the parameter, value, bound and source (SPO-Xchain-PRE-990). A fee above 2 ADA (`txbuild.HighFee`, shared with the witness review) gets a `WARNING` line when no Plutus script is carried (PR-991), and is refused under `--yes` (PRE-992) | `TestProtocolParametersOutsideTheirBoundsAreRefused`, `TestAbsurdProtocolParametersOfKoiosAreRefused`, `TestTheWiredParametersReaderRefusesAnAbsurdFee`, `TestAHighFeeIsSaidAndNotPaidUnasked`, `TestAPaymentWithAHighFeeIsSaidAndNotPaidUnasked` |
| F2 | low | Hardware canonical form | `txflow.CanonicalBodies` took the body that `cardano-hw-cli transaction transform` returned without comparing it with the one built. A device tool that was replaced could have another transaction signed, which the device shows but the summary did not. | **fixed**: both bodies are decoded through the `TxViewer` port and compared field by field, sets in any order; a difference refuses before signing (SPO-Xcustody-SEC-993) | `TestACanonicalBodyMustBeTheBuiltTransaction`, `TestTwoViewsAreTheSameTransactionOnlyWhenEveryFieldIs` |
| F3 | low | `httpfetch` | Pool metadata and anchor URLs, chosen by the chain, could be plain http to the loopback, so a URL on chain reached the operator's own services; the first 64 bytes of an error answer were printed. | **fixed**: https only, unless the Fetcher has `LoopbackHTTP` (only the operator's `[ipfs] gateway`, and tests); an error answer is reported by its status code alone (SPO-Xhosts-SEC-994, SEC-995) | `TestPlainHTTPToTheLoopbackIsRefusedByDefault`, `TestAnErrorCarriesNothingOfTheAnswer`, `TestTheGatewayHasAFetcherOfItsOwn` |
| F4 | note | Reference scripts | The selection spent a UTxO that holds a reference script, as upstream does (its fee uses `--reference-script-size 0`). The script is destroyed, and the fee is short, so the ledger refuses. | **fixed**: such a UTxO is left out with a `WARNING` line, and a payer with nothing else is refused (SPO-Xledger-PRE-996, OUT-997) | `TestAReferenceScriptIsNeverSpent`, `TestAPaymentWithAHighFeeIsSaidAndNotPaidUnasked` |
| F5 | note | `vaultkms/jsonscan.go` | Paths are keys joined with dots, so `{"data.ciphertext": …}` read as `{"data": {"ciphertext": …}}`. | **fixed**: a dotted key on the way to a wanted value is refused; elsewhere, as in token metadata, it is skipped as before (SPO-Xunlock-SEC-998) | `TestADottedKeyCannotStandForANestedOne` |
| F6 | note | Sums | `CheckCollateral` and the fee of a Plutus transaction (`scriptFees.EstimateFee`) added amounts without a check. No reachable input wrapped. | **fixed**: checked addition, an overflow is refused (SPO-Xledger-INV-999) | `TestCheckCollateralDoesNotWrap`, `TestTheScriptFeeDoesNotWrap` |

The property test of balancing (`TestBalanceConservesValueInEveryLayout`, fixed seed, 1000 cases) found no case where value is not conserved.

## Checked and found sound in round nine

**The Koios answer of `utxo_info` at a remote signer.** Only rows that were asked for are taken, once each, and a missing or doubtful row is unknown, not spent. A lying provider of the signer cannot change what comes from the body (outputs, fee, certificates, mint). It can move an own input to a foreign address or change its value and assets, so that the review shows less of the signer's money spent than is spent; or say an input is spent or unknown, which refuses a payment key. Nothing checks the resolved inputs against the outputs and the fee. The review says only "worked out here, from your own keys and your own view of the chain" and does not say that the figures rest on one provider. This is SPO-Xparty-SEC-604, left open in round seven.

## Not reviewed in round nine

* `sigv4.go` and `stsweb` of the KMS adapter, and the Koios parsing of proposals and vote tallies.
* The execution-unit prices of Plutus scripts are not bounded: they are not modelled in the parameters.
* Real devices and services.

# Round ten: the stake actions of a shared wallet over a session, the fixes of round nine, and `spo status`

A tenth review, of what was built on 2026-12-23: the rule that lets a member's key sign a stake action of a shared wallet over a session (`party.SharedBodyOf` and what calls it), the fixes of round nine, and `spo status`. The reviewer did not write the code and was asked to break it: to make a signer sign, a wallet pay or a screen say what the rules say cannot happen. Each finding came with a test that showed it, and each such test is now a regression test of the fix under a plain name. The reviewer read the code and wrote the tests; the tests were run afterwards, by the orchestrator, in a virtual machine of 2 CPUs and 4 GiB.

## Findings of round ten

No finding is critical or high. Three of the findings are holes in fixes of round nine.

| Id | Severity | Area | What can happen | State | Test |
| --- | --- | --- | --- | --- | --- |
| T1 | medium | Reference scripts, offline | The fix of F4 held only online. The snapshot in the transfer file lost the fact that a UTxO holds a reference script, so the offline selection spent it: the script is destroyed, or the ledger refuses the fee. | **fixed**: the snapshot keeps the fact in a field of the port's own, `spoReferenceScripts`, beside the `utxoJSON` that stays in upstream's shape, and cardano-cli's `referenceScript` field is read too. A file that says neither is taken as written, and `offline execute` warns when the chain shows a script the snapshot does not name (SPO-Xledger-INV-981) | `TestOfflineSelectionLeavesTheReferenceScriptOut`, `TestTheSnapshotKeepsTheReferenceScripts`, `TestExecuteWarnsOfAReferenceScriptTheSnapshotDoesNotName` |
| T2 | low | `httpfetch` | The fix of F3 refused plain http to the loopback only. A URL on chain that is https to the loopback, to a private or a link-local address (a metadata service at 169.254.169.254), a public URL that redirects there, or a name that resolves there was still connected to. | **fixed**: the dialer of the fetchers of chain-chosen URLs refuses every address that is not public, after the name is resolved and on every redirect; nothing is sent. The operator's own `[ipfs] gateway` keeps a fetcher that may reach a local address (`OperatorHost`, which was `LoopbackHTTP`) (SPO-Xhosts-SEC-996) | `TestAChainURLIsNotDialledToALocalAddress`, `TestARedirectToALocalAddressIsNotFollowed`, `TestTheWiredFetchersRefusePlainHTTP` |
| T3 | low | Protocol parameters | The bound of F1 on the price of a UTxO byte was 100 000 lovelace, 23 times mainnet's. Inside it a lying provider made an output that carries a token to somebody else hold 23.7 ADA where 1.02 is needed. It is not a fee, so no fee rule saw it. | **fixed**: the bound is 20 000 lovelace, at which such an output holds 4.74 ADA; a governance change beyond it needs a release that raises the bound (SPO-Xchain-PRE-990) | `TestAOneTokenOutputAtTheBoundHoldsUnderFiveADA`, `TestProtocolParametersOutsideTheirBoundsAreRefused` |
| T4 | low | `spo status` | A `kes.expire` record whose expiry period is later than the key can live (imported, or edited) was believed, so a key that had ended was `ok` and `--check` ended with 0. | **fixed**: with genesis values, a record whose expiry is beyond its start plus `maxKESEvolutions`, or whose start is after its expiry, is not believed and not clamped: the pool is unknown, with the numbers, and `--check` ends with 31 (SPO-Xcustody-INV-026) | `TestARecordThatOutlivesItsKeyIsNotBelieved`, `FuzzAKesExpiryRecordIsJudgedSafely` |
| T5 | note | `ipfs://` | What followed `ipfs://` was joined to the gateway's URL as it was, so `ipfs://../../x?y` asked the gateway host for a path outside `/ipfs/`. | **fixed**: a CID of letters and digits, then plain segments, or nothing is fetched (SPO-Xhosts-SEC-997) | `TestAnIPFSPathCannotLeaveTheGatewaysRoot` |
| T6 | note | `offline execute --yes` | A queued transaction was submitted without its fee being read. One that `spo` built was checked when built; one that the upstream scripts queued was not. | **fixed**: the fee is read from the signed transaction and shown as such; above 2 ADA it is said, and with `--yes` refused, as is a transaction whose fee cannot be read (SPO-Xchain-PRE-982) | `TestExecuteReadsTheFeeOfTheQueuedTransaction`, `TestExecuteYesSkipsTheQuestionButPrintsTheSummary` |

Two notes are kept as they are:

* **A grant names a script, so it covers both addresses of it.** A holder who grants a shared wallet to a coordinator grants the enterprise address and the staked one of the same script, with its delegation, withdrawal and deregistration. This is SPO-Xparty-SEC-866 as written. A holder may not expect it; the review of each request says in words what the body does.
* **`txview.Differs` compares an inline datum and a script reference as present or absent.** Two bodies whose datum contents differ compare equal. No body built here carries either, so a device tool that adds one changes the comparison; it becomes a finding the day a body with a datum is built.

## Checked and found sound in round ten

**The rule of a shared stake action.** A payment needs no certificate and no withdrawal. The table of certificates is closed by tag, and the form of each tag is checked; the credential must be the wallet's own script; a registration is only the first certificate and only with a delegation; a second delegation is refused; a deregistration stands alone; a withdrawal is exactly one, not zero, and from the script's own reward account. Every input and every output is at the wallet's exact address, there is at least one output, and the fee is at most 2 ADA. Votes, proposals, mint, required signers, collateral, reference inputs, a script data hash and a donation are refused, as are datums and script references.

**The decoder under the rule.** Unknown body keys and certificate tags are refused, as are duplicate map keys at every depth (so a non-canonical integer is a duplicate), duplicate set members, indefinite lengths, floats and extra elements of a certificate. Addresses are decoded strictly: trailing bytes and reserved types are refused.

**Deciding and approving.** While the signer's provider has not resolved the inputs a request can be neither reviewed nor approved, and when it has, the whole rule and the scope are applied again. The approval names the request, the hash of the body and a digest that covers what the review said of the shared wallet, and the shared wallets are read again before it. A request needs the wallet's script in what the holder granted to that coordinator. The address is compared as the exact string of the signer's own store, and the stake part must be the same script: a pointer address, the enterprise twin and a key as stake part fail. A review that was folded or clipped refuses the question.

**The parameters and the fee.** Every reader of protocol parameters the commands use is wrapped by the guard, `--parameters` included. Every use case that signs or submits passes the confirmation of a high fee, or has its own.

**`spo status`.** Every string of a record is cleaned before it is printed, the pending items are capped, the placing of a slot in time is bounded, and unknown and expired never rank below ok.

## Not reviewed in round ten

* The addresses refused by T2 do not include NAT64 (`64:ff9b::/96`) and the old IPv4-compatible form (`::a.b.c.d`).
* `assign.go` and the coordinator's own rule were read only in passing: they add checks, and the signer is the guard.
* `sigv4.go` and `stsweb` of the KMS adapter, and the Koios parsing of proposals and vote tallies, as in round nine.
* SPO-Xparty-SEC-604 is as round nine left it: a signer's own provider is trusted for the address and value of the inputs.
* Real devices and services.
