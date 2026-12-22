# ADR 0017: Holder peers, mail between two devices that are never online together

Status: accepted, 2026-12-22 (GitHub issue #37), by the coordinating session under the owner's delegation ([decisions](../../development/owner-decisions.md)). Built as described, and off until three operators turn it on. It has been tested in one process and **not yet between three real machines** (PM14 of the [concerns register](../../development/go-reference-implementation-concerns.md)); that should happen before it is recommended to operators. It fills in the deferred "holder peer" of [ADR 0016](./0016-one-binary-peer-mail.md) decision 3 and changes nothing else in that record. The envelope of [ADR 0005](./0005-party-envelope-and-signing-policy.md) is unchanged. The requirements are in [Xmail](../../../spec/extensions/Xmail.md).

## Context

A writes to C. Mail moves only while both devices are in a session, so if A and C never overlap inside the time to live, the item expires. ADR 0016 calls this the honest limit and names the way out: a third device B, one of the group, enrolled with both and running `spo session` or `spo serve`, keeps A's sealed envelope and hands it over when C connects.

The owner's constraints: no point of centralisation, one binary, mail for a user who is away waits in a queue with a time to live. [ADR 0013](./0013-tailnet-relay-and-mailbox.md) solved the same problem with a separate relay service. It was removed for what it brought along: a second program, an access list, a login, a host that somebody runs for the others. None of that may come back.

## Alternatives

| Alternative | Why not |
| --- | --- |
| Do nothing | The sender finds out after 7 days that a signature request never arrived. |
| Only recommend service mode | It solves the problem for mail to and from the device that serves. It does nothing for A and C when only B serves, which is the usual small group. It stays the first recommendation: a device that serves needs no holder. |
| Every common peer holds, by default | Every device would learn who writes to whom, and its disk would be open to every peer, without its operator having asked for either. |
| Gossip: a holder passes items on to other holders | More copies and more observers for each hop, and nobody can say who has an item. Groups here are small. |
| Fetch from A's own remote store (ADR 0016 decision 6) | C would need credentials to A's bucket. That is a shared service again. |
| **Named holders, allowed by all three operators** | Chosen. |

## Decision

### 1. Who holds for whom: three yeses, default off

Nothing is held until all three operators have said so, each on their own device and in any order:

* **A and C** each allow it: "B may hold mail between me and that peer" (`spo party hold allow B --for C` at A, `spo party hold allow B --for A` at C).
* **B** offers it: "I hold mail between A and C" (`spo party hold offer A C`).

A **hold grant** always names one holder and one pair. There is no "anybody may hold". `--for-all` gives one holder a grant for each party enrolled at that moment, after listing them (section 12). It covers both directions of the pair, because C's answer and C's receipt have to come back. Any of the three ends it (`deny`, `withdraw`). Each device enforces its own part whatever the others say:

| Device | Refuses, unless |
| --- | --- |
| A | gives an item to B only when A's operator allowed B for C, and B's last word is that it holds for C |
| B | stores an item only when B's operator offered the pair, and the last word of both A and C is that they allow it |
| C | takes an envelope from B's hand only when C's operator allowed B for the envelope's signer |

### 2. How they know of each other: signed terms

A cannot see B's registry. So each device tells the devices concerned what it agreed to, in an ordinary signed and sealed envelope, **`HoldTerms`**: the peers for which the recipient *may hold* the sender's mail, and the peers for which the sender *holds* the recipient's. It is a full statement and not a change; a serial number makes the newest win, so a lost or repeated one does no harm.

B names C to A only after all three yeses. So B never discloses a party of its registry to somebody who has not already named that party to B.

**What backs B's word that it knows C?** B's signature, and nothing else. This is enough, because a false offer gains nothing: A only ever gives B an envelope that A's own operator allowed B to hold for C, and it is sealed to the key A enrolled C with. If B lied, the item is not delivered, which B can cause anyway. A statement of C, passed on by B, was considered; it adds a second signature format and removes no attack.

### 3. The envelopes

The link stays a dumb pipe, and the envelope of ADR 0005 stays as it is. Five message types are added, all between two enrolled parties and checked in full like any other. `HoldTerms` is one; the others are:

| Type | From, to | Says |
| --- | --- | --- |
| `HoldCarry` | A to B | Hold this sealed envelope for that party until that time. |
| `HoldAnswer` | B to A | I hold the envelope with that hash; or I have no room for it now. |
| `HoldHandover` | B to C | This sealed envelope is from that party. |
| `HoldReceipt` | C to A | My device is done with your message of that id. |

The carried envelope is the one of A's outbox, inside a padded one that A sealed to C (section 12). C takes the padding off and opens it as if A had handed it over: signature, recipient, window, role, scope and replay log. C's device then keeps, refuses or lists it exactly as it does on the direct path, and there is no second set of rules.

`HoldCarry` and `HoldHandover` are made when they are sent and live for an hour at most, so they fill no replay log. They are taken over the peer link only, never from a file. A `HoldCarry` that B may not take is refused as any unauthorised message is, with a record at B and no answer.

**No chain.** Neither of them, nor `HoldTerms` or `HoldAnswer`, may be carried. An item passes at most one holder.

### 4. What may be carried

An explicit list: signing requests, signatures, refusals and closing notices, text messages, wallet-proof questions and answers, wallet bindings and wallet revokes, and hold receipts. A new type is not carried until somebody adds it.

* **Anything for a pool cold key is never carried.** A holder is reached over a network. The outbox already keeps such an item from the link; the use case that gives an item to a holder checks it again; and C treats whatever comes out of a holder's hand as arrived over a network, so it refuses a cold-key request even if a sender's device misbehaves.
* **Wallet proofs are allowed.** A question and its answer name both devices and a window of at most 24 hours, so a holder can only make them late.
* **Wallet revokes are allowed.** They only take trust away, and the wallet's signature is their authority. More paths are better here. A holder can suppress one, so the sender's status does not say "delivered" before C's receipt.
* **Rotation announcements are not.** Accepting one changes whom a device trusts, the sender's old key is about to be destroyed, and the holder itself is one of the devices that must learn of the change. `party rotate --link` and the file stay the two ways.
* **Link cards, invitations and link greetings are not.** They hold or set up addresses.

### 5. What a holder learns, and what it can do

**It learns:** that A writes to C and C to A, the size class of each envelope, when it was given and taken, how long it may wait, and that C's device has taken it. With A's and C's presence, which every peer sees anyway, it can guess at the course of a signing round. It does not learn the type, the text, the transaction or the message id. All this is said by `spo party hold allow` before the operator agrees to it.

**It keeps ciphertext.** On the direct path a recorded packet is protected by the tunnel's short-lived keys as well. A holder has the sealed envelope itself. If C's identity key ever leaks, a holder that kept copies can read them. Ending a grant does not take copies back.

**It can** drop, delay, repeat and reorder. None of this breaks safety:

| It does | What happens |
| --- | --- |
| Drops | The item stays in A's outbox, A still delivers it directly, and it expires there as it would without a holder. A never read "delivered". |
| Delays | The expiry is inside the seal. C refuses a late one. A signing request ends with its transaction. |
| Repeats | C's replay log refuses it; there is one entry and one effect. |
| Reorders | Order was never promised to the receiver ([ADR 0005](./0005-party-envelope-and-signing-policy.md)). At worst C is shown a request whose collection is closed; the coordinator refuses an answer to it. |
| Changes, or invents one | It has no key of A. C refuses it, and records it against B. |
| Claims "C has it" | It cannot. Only a receipt signed by C's device, or C's answer, says so. |
| Claims "I hold it" and does not | A shows "held by B's device", which is B's word, and goes on trying C itself. |

### 6. Limits

A holder's disk is what its peers could fill. All limits are checked before anything is stored. A holder with no room says so, and A asks again after an hour:

* one envelope: 256 KiB;
* from one sender: 32 items and 1 MiB, shared out equally among the parties it may have mail held for here, so that one that takes nothing cannot use up the room of the others;
* for one recipient: 64 items;
* in all: 128 items and 4 MiB.

The totals are small on purpose: held items are in the holder's sealed workspace.

**Holding never extends a life.** The holder deletes an item at the expiry the sender named, and never later than 30 days. A sender that names a later time than the seal says only wastes its own share, since C reads the time inside.

### 7. What the sender reads

An item given to a holder is not delivered. It goes on waiting in A's outbox and still goes to C directly if the two meet. Three sentences are added:

* `waiting: held by B's device for C since T; no word yet that C has it`
* `expired at T: held by B's device, and no word came that C has it; it is not sent any more`
* `withdrawn at T: what it was about was closed; the copy held by B's device may still have reached C`

"Held" is shown only after B's signed `HoldAnswer`, because an acknowledgement of the link means "accepted or refused". "Delivered" is shown only after C's `HoldReceipt` (or C's answer to the item). The receipt goes the way of all mail: directly if A and C meet, else through a holder. A receipt gets no receipt. One that arrives after the item expired corrects the status to "delivered", with the time of C's receipt.

### 8. Duplicates

A holder is used when the recipient has not been connected for a short while (15 s). It gets a copy; the original stays. If A then meets C, or if two holders have the item, C gets it more than once and the replay log makes it one. C answers a repeat with a receipt again, so a lost one is replaced.

### 9. Revocation

* **B revokes A or C:** the grants of that party and every item from or for it go in the transaction of the revocation. Nothing of it is handed over afterwards.
* **Any of the three ends the grant:** B drops what it holds between the two (when the new terms arrive, if it was A or C), and A stops showing the waiting item as held when B's new terms arrive. If it expires later, its status still names B, since a copy may have arrived. This asks B to do it; it does not prove it.
* **C revokes B:** the connection ends, and C takes nothing from it. A's item waits at A.
* **A revokes B:** A gives it nothing more. A copy that B has can still reach C, if C still trusts B. It is A's own message, so this is not prevented.
* **A revokes C:** A's outbox drops C's items and the new terms tell B to do so.
* **C revokes A:** C refuses whatever A signed, whoever hands it over.
* **A new identity** (rotation) of any of the three ends its grants, since a grant names a fingerprint. They are given again by hand.

### 10. Why this is not the relay again

| | Relay (ADR 0013, removed) | Holder |
| --- | --- | --- |
| Program | A second one | `spo`, inside the session loop |
| Who | A server for everybody on its list | A member of the group, enrolled by both |
| Admission | Registry, login, access list of its own | The party registry and the peer link that exist |
| Needed | Yes, all mail went through it | No. The direct path comes first. Without a holder everything works as before |
| How many | One for a group | Any number. Several may hold the same item |
| Sees | All traffic of all members | The items of the pairs that chose it |

What it shares with the relay is the threat analysis of ADR 0013: a party that stores and forwards sees metadata, and can withhold. That is why it is opt-in and why its word never counts as delivery.

### 11. Where it lives

In the **Mail** context. `domain/mail` has the rules: `HoldGrant` (who agreed to what), `HeldItem`, the limits, which types may be carried and the sentences. `app/mail` keeps the two records through the store port: the grants with the terms last heard, and the held items, one record for each envelope beside a list of what is held. `app/holding` has the use cases, apart from the records, because giving, taking and settling share a transaction with the outbox, the replay log and the audit events. `app/session` calls them in the round it already makes. The link and its port do not change.

### 12. Policy, decided 2026-12-22

The record first left these to the owner, who delegated them ([decisions](../../development/owner-decisions.md)). All are built.

1. **One command for every peer: yes, with the list shown.** `spo party hold allow HOLDER --for-all` lists each pair it discloses to the holder and then asks. It is a snapshot: a party enrolled later is not included (SPO-Xmail-IF-064).
2. **Padding: on by default.** A holder sees one of four sizes, so a short message, a receipt and a signing request of up to 8 KiB look alike. The filling must be inside a seal: an envelope says where it ends, so filling behind it would hide nothing from the holder. A therefore seals its envelope to C once more, with the filling (`HoldPadded`). The recipient takes it off before any check, and the limits count padded sizes, so a sender's 1 MiB is 32 small items or 4 of the largest class. `[mail] hold_padding = false` turns it off (SPO-Xmail-SEC-021).
3. **Grants over a rotation: not carried.** Each operator agreed to a fingerprint. `party rotation accept` and `party rotate` say which grants ended and the command that gives each again (SPO-Xmail-INV-028).
4. **Room: a share for each recipient** of a sender's places and bytes (section 6, SPO-Xmail-INV-026).
5. **A repeat that a holder brings** is recorded against the holder, not as a refusal of the signer (SPO-Xmail-INV-027).

## Consequences

* A group in which one member serves can exchange mail with no overlap between the others.
* The holder's operator takes on up to 4 MiB of other people's ciphertext, and knowledge of who writes to whom.
* Three commands on three devices are needed for each pair. That is the price of the opt-in.
* A signing request still lives 7 days at most, and the way there and back must fit in it.
