+++
id = "Xmail"
kind = "extension"
title = "Peer mail: outbox, inbox, sessions and service mode"
status = "draft"
contexts = ["key-custody", "pool-operations"]
use_cases = []
depends_on = ["Xparty", "Xpeerlink", "Xwalletproof"]
+++

# Xmail: mail between two devices, with no server

This spec is not upstream behaviour. It holds decision 3 of [ADR 0016](../../docs/explanation/adr/0016-one-binary-peer-mail.md): each device keeps its own outbox and inbox in its sealed store, and hands envelopes to a peer's device when both are in a session. The envelopes, who may send which, and what each does are in [Xparty](./Xparty.md); the connection is in [Xpeerlink](./Xpeerlink.md); wallet proofs are in [Xwalletproof](./Xwalletproof.md). The withdrawn code `Xmailbox` (the relay of an earlier design) is something else, and its ids are not used again.

Terms: an **item** is one sealed envelope in the outbox for one recipient. An **entry** is one envelope that was accepted, as the inbox lists it. A **session** is the time a device runs the peer link, with an operator present (`spo session`) or without (`spo serve`). An **acknowledgement** is the word of the recipient's *device* that it committed the envelope or refused it for good. It does not say that a person read it.

## Interface

- **SPO-Xmail-IF-001** **Text message.** An envelope of type `note` carries 1 to 4096 bytes of UTF-8 text with no control character but line feed and tab. It is signed and sealed as every envelope is, is accepted from any active enrolled party, and has no effect but its entry in the inbox. `spo message NAME [TEXT]... [--file FILE] [--days N]` queues one; N is 1 to 30, 30 by default.
- **SPO-Xmail-IF-003** **One desk and one loop.** A session gives every envelope to one use case, which finds from the verified envelope whether it is for the coordinator, for the signer or for the mail itself. The loop does four things until it is told to stop: it receives, it delivers the outbox (INV-003), it records who is online, and once a minute it does the coordinator's housekeeping. It works through the port of the link only. One of `spo session`, `spo serve` and the two older commands (IF-023) runs per workspace.
- **SPO-Xmail-IF-005** **Rotation over the link.** The link knows a device by its identity, so an announcement of a new identity cannot travel once the identity changed. `spo party rotate --link` prepares the new identity, hands each peer that comes online within one minute its announcement under the old one, and then changes the identity. Announcements that were not acknowledged stay in the outbox for a file and say so (OUT-001). The peer still confirms the new fingerprint by hand (SPO-Xparty-PR-005). Its link card stays valid.
- **SPO-Xmail-IF-010** **Renewed wallet proof.** `spo party proof send [NAME]...` queues this device's own wallet binding for the named parties, or for all active ones. On arrival it is verified for the device that sent it and stored as an offer; the recorded proof does not change. `spo party proof accept NAME` shows the recorded and the offered wallet key, asks for the first four groups of the party's fingerprint, read out over another channel, and never shows those groups. `spo party proof reject NAME` drops the offer. `accept NAME --binding BFILE` takes a binding from a file instead. A binding older than the recorded one, or covered by a revoke, is refused.
- **SPO-Xmail-IF-011** **Revoked wallet proof.** `spo party proof revoke` makes a statement, signed by the wallet key, that withdraws what that key signed for this device (the default), for another device (`--of NAME`) or for every device (`--all-devices`), and queues it for all active parties or those named with `--to`. The signature is made by a key of the vault (`--key`) or by an external wallet (`--print`, then `--import`). The receiving device verifies the wallet's signature and applies the revoke at once, because it only takes a label away. It keeps the revoke, so that an older binding of that key and device is refused later. A revoke of a key that vouches for no enrolled party and has no offer is refused and not kept.
- **SPO-Xmail-IF-020** **Inbox commands.** `spo inbox` lists first what waits for a decision of the operator, each with the command that shows it (signing requests, new identities, questions for a wallet proof, offered wallet proofs), and then the entries, with a star on each unread one. `spo inbox read ID` shows one and marks it read, `spo inbox delete ID...` removes entries and nothing they are about, and `spo inbox import` takes envelopes from files. An id is given by a prefix of at least 4 hexadecimal digits that fits one entry. `spo party inbox import` is the older name of the last.
- **SPO-Xmail-IF-021** **`spo session`.** It opens the workspace as any command does, says who can be reached and when each was last online, how much waits in both boxes, and then one line for each thing that happens. The text of a message is shown as it arrives. Ctrl-C ends it, which is not an error; an error of closing the link is.
- **SPO-Xmail-IF-022** **`spo serve`.** The same loop with nobody at the keyboard. It asks nothing after its start and prints no text of a message, because the output of a service is usually kept in a log that is not sealed. It is opened as any command is, with an operator present: there is no unattended unlock and no option that keeps a passphrase.
- **SPO-Xmail-IF-023** **The two older commands.** `spo party serve` and `spo party connect` are deprecated. They still run, for a peer that has an invitation and no link card (SPO-Xpeerlink-IF-204), and print at each start what replaces them.
- **SPO-Xmail-IF-024** **Outbox commands.** `spo outbox` lists every item with its status (OUT-001) and, while it waits, its remaining time. `spo outbox retry ID` makes an item wait again that was written to a file or sent without an acknowledgement; one that was delivered, declined, withdrawn or expired cannot. `spo outbox export DIR` writes what waits as files, for peers that never share a session and for everything of a pool cold key. `spo party outbox status`, `retry` and `export` are the older names.
- **SPO-Xmail-IF-025** A command that queues something for a party whose link card is not here says that the two devices cannot connect yet, and names the commands that exchange the cards and the way by file. It does not say only that the party has not been online.

## Outputs

- **SPO-Xmail-OUT-001** **Status.** An item is shown with one of these sentences, NAME being the local name of the recipient and T a time in UTC. None says more than this device knows; only an acknowledgement, or an answer to the item, makes one "delivered".

| State | Words |
|---|---|
| delivered | `delivered to NAME's device at T` |
| written to a file | `written to a file at T: this device cannot tell whether NAME has it` |
| sent by an older transport | `sent to NAME at T, not acknowledged` |
| declined | `declined by NAME at T: REASON` |
| withdrawn | `withdrawn at T: what it was about was closed, and it was not delivered to NAME` |
| expired, never sent | `expired at T: it was not delivered to NAME, and it is not sent any more` |
| expired after a try | `expired at T: NAME's device never acknowledged it, and it is not sent any more` |
| waiting, peer not seen | `waiting: NAME has not been online yet` |
| waiting, peer away | `waiting: NAME has not been online since T` |
| waiting, peer here | `waiting: NAME is online and it is sent next` |
| waiting after a try | `waiting: NAME's device did not acknowledge it at T; it is sent again` |
| waiting, cold key | `waiting for a file: anything for a pool cold key never goes over a network (spo outbox export DIR)` |
| waiting, new identity | `waiting for a file: NAME knows this device by its old identity until it has this, so the peer link cannot carry it (spo outbox export DIR)` |

- **SPO-Xmail-OUT-002** A recorded wallet proof is shown by `spo party show` and `spo party list` as revoked when a kept revoke covers it, with the time of the revoke, and as ended when its time ran out. Neither is shown as proven.

## Security

- **SPO-Xmail-SEC-001** The rule for pool cold keys (SPO-Xparty-PRE-004) is applied before an item reaches the link: an item for a cold key is not among those that are due, and the use case that sends one checks it again. A request for a cold key that arrives over a network is refused by the receiver.
- **SPO-Xmail-SEC-002** A connection grants nothing. Each envelope is checked against the registry as it is when the envelope is handled: its signature, its recipient, that the sender is enrolled and active, the role the sender needs, its time window and the replay log. Revoking a party drops what waits for it in the same transaction and ends its connections; nothing is sent to it or accepted from it afterwards. The mail packages import no adapter, no tunnel library and no network package.
- **SPO-Xmail-SEC-003** What a peer sends decides nothing. A request is signed only after `party approve`, a new identity and an offered wallet proof count only when the operator confirms them, and a text message is only shown. The one thing applied on arrival is a revoke that carries the wallet key's own signature, because it only removes trust.
- **SPO-Xmail-SEC-004** **A session cannot sign.** The signer it receives requests with gets a directory that tells which signer would answer for a key and gives out nothing that signs, and a gate that always refuses. No command, flag or setting of `spo session` or `spo serve` approves or signs. What a session queues by itself is the refusal of a request that fails a check (SPO-Xparty-PRE-007 says which are sent) and the notice of a collection that ended (SPO-Xparty-INV-035).
- **SPO-Xmail-SEC-005** The text of a message is data of the peer. Each line is shown behind a bar, and a character that a terminal acts on, or that changes the direction or the look of text, is shown as an escape.

## Invariants

- **SPO-Xmail-INV-001** **Time to live.** An item waits at most 30 days, a signing request at most 7 days and never past its transaction's own end. The time is inside the sealed envelope, so the recipient refuses a late one too.
- **SPO-Xmail-INV-002** **Nothing disappears silently.** An item whose time ran out is never sent. It stays listed as expired, and a running session says so once; a session that starts counts what ran out in the last 7 days, when none was open to say it. Items that are done stay listed for 30 days, at most 256 of them; one that waits is never dropped for room. (This replaces "is dropped" of the first text of ADR 0016 decision 3.)
- **SPO-Xmail-INV-003** **Delivery.** The outbox and the time each peer was last online are in the store, so they survive a restart. When a peer is online its items are sent in the order they were queued, one at a time, each waiting for its acknowledgement. What another command queues is found within seconds. Peers do not hold each other up.
- **SPO-Xmail-INV-004** **Retries.** An item that was not acknowledged keeps waiting: it may have arrived, and the replay log of the recipient makes the repeat harmless. Later items of the same type wait behind it, and items of other types go on. The next try comes after 5 s, doubling to 5 min, and at once on a new connection. A receiver that cannot take an envelope *now* (its store fails, the inbox is full, the sender's clock is ahead) declines it, so that the sender keeps it; one that refuses it for good, or has it already, acknowledges it.
- **SPO-Xmail-INV-005** **Once.** The replay entry, the inbox entry, the effect and the audit event of an envelope are committed in one transaction, and the acknowledgement follows it. A repeat makes no second entry and no second effect.
- **SPO-Xmail-INV-006** **Bounds.** The inbox keeps at most 100 text messages and 256 other entries of one party. The oldest read message makes room for a new one; when none is read, the new one is not taken and stays with its sender. Of the other entries the oldest goes: what it was about has its own record.
