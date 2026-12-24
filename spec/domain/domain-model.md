# Domain model

The model a reimplementation is built on. It is derived from the upstream specs, not from the Bash: every invariant below cites the requirement ids it comes from, so a test can check the aggregate against upstream behaviour. Terms are defined in the [glossary](./glossary.md); contexts in the [context map](./context-map.md); boundaries in [ports](./ports.md).

The upstream scripts have no explicit model. State is implicit in which files exist, and every script re-derives it. The port should make that state explicit: one aggregate per consistency boundary, mutated only through its own operations, persisted atomically by the `Store` port.

The contexts of upstream's scripts are under [Aggregates by context](#aggregates-by-context). What the port adds, peers above all, is under [Contexts of the extensions](#contexts-of-the-extensions). Where the Go implementation does not yet keep a rule inside the aggregate named here, the [architecture audit](../../docs/development/architecture-audit.md) says so.

## Design rules

1. **Use cases depend on ports only.** A use case never knows whether keys live in files, SQLite, PostgreSQL or a hardware wallet, nor whether chain state comes from a node, Koios or a snapshot.
2. **Work mode is adapter selection, not branching.** Upstream has `online` / `light` / `offline` branches in nearly every script. The port selects `ChainQuery`, `Submitter` and `Transport` adapters once, at composition time. A use case that cannot run without chain access declares it; the composition root refuses to wire it in offline mode.
3. **Secrets never cross a port in plaintext.** `Vault` returns handles. Only `Signer` and the explicit `Vault.exportPlaintext` touch key material. This generalises upstream's best property (SPO-Ptx-SEC-001: keys reach cardano-cli through an anonymous pipe) and removes its weakest (SPO-Pfiles-SEC-002: plaintext `.skey` files are the default).
4. **Aggregates enforce invariants; scripts only checked them.** Upstream refuses an invalid operation at run time, often after side effects (SPO-04c-OUT-001). Aggregates make the operation unrepresentable, or atomic.
5. **Parity is behavioural.** The port reproduces every normative requirement, including refusals and their meaning. It is not bound to exit codes or message text. Where upstream behaviour is an *Upstream quirk*, the port records a decision: reproduce it, fix it, or make it configurable. The decision is recorded in the use case's test, citing the id.

## Aggregates by context

### `pool-operations`

**`StakePool`** (root), identified by the pool id (hash of the cold verification key).

| Part | Kind | Notes |
| --- | --- | --- |
| `ColdKey` | key reference (vault or hardware) | never online in the recommended setup |
| `ColdCounter` | entity | the opcert issue counter (`node.counter`) |
| `VrfKey` | key reference | |
| `KesState` | value object | `current` (newest generated key number), `next` (number the next key must have) |
| `KesKey[n]` | key references, numbered | |
| `OperationalCertificate[n]` | entities | `(kesKey n, counter, startPeriod)` |
| `PoolRegistration` | entity | the descriptor (`pool.json`), see below |

Invariants:

* **KES rotation is a two-step state machine.** Generation requires `current < next` and sets `current := next` (SPO-04c-PRE-001, SPO-04c-OUT-003). Issuing an opcert for key `current` sets `next := current + 1` (SPO-04d-OUT-003). Generating twice without an opcert in between is refused.
* **Every opcert issue increments the cold counter**, so issuing is not idempotent and must not be retried blindly. See [04d](../upstream/scripts/04d_genNodeOpCert.md) and the handoff Gotchas.
* **The on-chain counter gates issue.** The new opcert's counter must exceed the counter of the last block the pool made. In light mode upstream reads an unanswered Koios query as "no block made yet" (SPO-04d-SEC-003, SPO-04d-MODE-003). The port must treat "unknown" as distinct from "none".

**`PoolRegistration`**: the pool descriptor (pledge, cost, margin, owners, reward account, relays, metadata URL and hash) and its lifecycle *Draft → CertificateIssued → (Collecting witnesses) → Registered → (Updated)* → *RetirementScheduled → Retired*. The full descriptor schema is in [05a](../upstream/scripts/05a_genStakepoolCert.md). The deposit is paid only on first registration; re-registration is detected per work mode ([05c](../upstream/scripts/05c_regStakepoolCert.md), SPO-05c-MODE-001 to SPO-05c-MODE-003).

**`WitnessCollection`**: what upstream keeps in the descriptor (`regWitness`) while a registration waits for signatures (SPO-05c-OUT-002, SPO-05c-INV-005). In the port it is the `SigningSession` of [Collaboration](#collaboration), which also serves a transaction that is about no pool; the states are the same.

| State | Entered by |
| --- | --- |
| `Absent` | initial; after `Submitted` or `Discarded` |
| `OpenIncomplete` | created by `RegisterPool` with at least one slot unsigned |
| `OpenComplete` | the last slot's witness imported |
| `Expired` | the chain tip passes the body's TTL (derived, no write; SPO-05d-INV-003) |
| `Submitted` | the assembled transaction submitted or queued |
| `Discarded` | an explicit clear (SPO-05d-INV-001) |

Each slot is `(role, keyHash, signerAssignment, witness?)`. Upstream checks only textual equality of the request id, type, pool and signer (SPO-05d-INV-005). It does not check that a witness is a valid signature by the slot's key over the stored body (SPO-05d-INV-006). The port must check this on import. Only owner stake-key slots are signable through the upstream flow (SPO-05d-INV-007).

### `stake-delegation`

**`StakeAccount`** (root), identified by the stake address. State: `Unregistered → Registered(deposit) → Delegated(pool?, drep?) → Deregistered(refund)`. Registration takes the deposit from protocol parameters ([03b](../upstream/scripts/03b_regStakingAddrCert.md)); deregistration refunds the deposit recorded in the certificate ([08b](../upstream/scripts/08b_deregStakingAddrCert.md)). Pool delegation ([06](../upstream/scripts/06_regDelegationCert.md)) and vote delegation ([22b](../upstream/scripts/22b_regVoteDelegCert.md)) require `Registered`.

### `wallet`

**`PaymentAccount`** (root): a payment credential, optionally paired with a `StakeAccount` (a base address), backed by a key reference or a hardware key. Its balance is a projection of chain state, never stored as truth. Upstream spends **every UTxO** of the address in each transaction: there is no coin selection (SPO-Ptx-INV-002). Parity means reproducing this by default; a selection strategy is a port extension.

### `transaction-construction` (shared kernel)

**`TxDraft`** → **`TxBody`** → **`SignedTx`**, the pipeline of [Ptx](../upstream/patterns/Ptx.md):

* `TxDraft` gathers intent: inputs (all UTxOs, filtered by `Pparam` tokens), outputs, certificates, withdrawals, votes, proposals, metadata, mint, and the required signers.
* `TxBody` is fixed by a fee computed with a constant witness count per script (SPO-Ptx-INV-006) and a TTL of `tip + defTTL` (SPO-Ptx-INV-001). Change returns every asset to the payer (SPO-Ptx-INV-004, SPO-Ptx-INV-007).
* `SignedTx` is built from the exact body the operator confirmed (SPO-Ptx-INV-010). Nothing is rebuilt after confirmation.

Value objects: `Lovelace` (integer, never float; upstream uses `bc`), `AssetId` (policy id + hex name), `MultiAsset`, `MinOutputValue` (the Babbage+ size rule, SPO-Cutxo-INV-005 to SPO-Cutxo-INV-007; verify against the ledger before relying on it, see the open question in [Cutxo](../upstream/common/Cutxo.md)).

### `governance`

* **`DRep`**: key or script credential; `Registered(deposit, anchor) → Updated(anchor) → Retired(refund)`. The refund is the deposit in the on-chain DRep state ([21b](../upstream/scripts/21b_regDRepCert.md), [21d](../upstream/scripts/21d_retDRepCert.md)).
* **`CommitteeMember`**: a cold credential with an authorised hot credential; `Authorised(hot) → Resigned` ([23c](../upstream/scripts/23c_regComAuthCert.md), [23e](../upstream/scripts/23e_retComColdKeys.md)). Upstream refuses both operations in offline mode.
* **`Vote`**: `(voterRole, voterCredential, actionId, decision, anchor?)`. Which role may vote on which action type is a rule of [24a](../upstream/scripts/24a_genVote.md).
* **`GovernanceAction`**: one of seven kinds, with deposit, return address, anchor and a previous-action chain ([25a](../upstream/scripts/25a_genAction.md)). Treasury withdrawal and parameter change may need the guardrail script ([25b](../upstream/scripts/25b_regAction.md)).
* **`Tally`** (read model): the derived DRep, SPO and committee percentages and thresholds of [24c](../upstream/scripts/24c_queryVote.md) (SPO-24c-OUT-001 to SPO-24c-OUT-005). A projection only; it never gates a transaction.

### `native-assets`

**`Policy`** (native script: key hash, optional `before` slot) and **`Asset`** (policy + name, with a local record of minted and burned amounts and registry metadata). Upstream updates the local record when an offline transaction is queued, not when it is submitted ([11a](../upstream/scripts/11a_mintAsset.md)). The port updates it when the transaction is **confirmed**: the change waits as a `PendingUpdate`, identified by the transaction id, and is applied once ([Xconfirm](../extensions/Xconfirm.md)). The registration and retirement records of a pool wait in the same way.

### `air-gap-transfer`

**`TransferBundle`**: the chain snapshot (protocol parameters, era, tip, address UTxOs, reward accounts, DRep state), the queue of signed transactions, the history, and attached files ([Ptransfer](../upstream/patterns/Ptransfer.md)). `new` resets it entirely. `execute n` submits entry *n* and removes it on success. The bundle holds no signing keys but does hold balances and signed transactions (SPO-Ptransfer-SEC-002). Upstream rewrites it non-atomically with no lock (SPO-Ptransfer-INV-002), and `extract` trusts stored paths (SPO-Ptransfer-SEC-001).

### `key-custody`

**`KeyRef`**: a reference to a key that a `Signer` can use: a role and the identity of the object it belongs to. It does not say where the key is ([Xidentity](../extensions/Xidentity.md)). A use case states a `Demand` (role, operation, features), each signer declares a `Profile` of what it can do, and the `Plan` that matches them is made before anything is signed. A use case cannot tell a vault key from a hardware key or from the key of another party (SPO-Xidentity-INV-016). The upstream hardware marker is a vkey whose description contains `Hardware` (SPO-Pfiles-INV-001); upstream selects the signer from which key file exists (SPO-Pfiles-INV-002).

Upstream protection levels, in increasing order: plaintext `.skey` at mode `0400`, a gpg-wrapped envelope (SPO-Ckey-OUT-001), hardware. The port's floor is the sealed vault: the first level does not exist as a stored state, only as an audited export.

**`Workspace`** (root, identified by the workspace id): the sealed store seen as something to unlock. Its parts are the slots (passphrase, recovery key, security key, Vault or KMS) and the policy (`standard`, `hardware`, `strict`). A change of slots is checked as a whole table against the policy, and weakening the policy is never a side effect ([Xunlock](../extensions/Xunlock.md)).

## Contexts of the extensions

These have no upstream script, so no spec's front matter names them and they are not in the [context map](./context-map.md). [ADR 0016](../../docs/explanation/adr/0016-one-binary-peer-mail.md) decides them.

They depend on each other in one direction. Collaboration queues with Mail, and Mail sends over the Peer link. Mail and the Peer link know of Collaboration only its published language: fingerprints, message types and cards. No context depends on the TUI or the commands.

### Collaboration

**`PartyRegistry`** (root): all enrolled parties of this device. Uniqueness is a rule of the set, so the set is the aggregate and not the single party.

| Part | Kind | Notes |
| --- | --- | --- |
| `Party` | entity, identified by the fingerprint | identity (signing and encryption key, optional node key), local name, roles, state `active` or `revoked` |
| `Scope` | value object | the key roles and pools a coordinator may ask for, and `unscoped` |
| `WalletProof` | value object | the dated binding of a wallet key to the device, with its evidence |
| `LinkIdentity` | value object | the dial key and address from the party's newest link card |

Invariants:

* An identity is known by the fingerprint of its two public keys (SPO-Xparty-INV-002), and enrolling is a decision of each side (SPO-Xparty-INV-004).
* No two parties share a fingerprint or a name, and no two active ones a node key, as listener or as dialler.
* A revoked party's envelopes are refused, also those made before (SPO-Xparty-INV-005).
* A `Rotation` replaces one identity by one successor in a single transaction, and what was in flight is asked again (SPO-Xparty-INV-032, SPO-Xparty-INV-033).
* A proof is a label. It gives no role, scope or authority (SPO-Xparty-INV-104).

**`SigningSession`** (root, identified by the collection id): the coordinator's side of several signatures on one body.

* The body is final when the session opens (SPO-Xparty-INV-012), and expiry is derived from the chain tip and never stored (SPO-Xparty-INV-015).
* A slot is filled once, by a compare-and-set on the version (SPO-Xparty-INV-014), with a witness that was verified against the stored body.
* Who is asked for an open slot can change; the key that must sign cannot (SPO-Xparty-INV-203).
* When it ends, every party that was asked is told, once (SPO-Xparty-INV-035).

**`SigningRequest`** (root on the signer's device, identified by the message id): `pending → signing → approved`, or `refused`. Two marks stand beside the state: *not yet checked*, while this device's chain view gave no answer (SPO-Xparty-INV-201), and *closed*, once the coordinator said that the session ended (SPO-Xparty-INV-036).

* Only a pending request is claimed for an approval, and the claim is judged against the state at that moment (SPO-Xparty-INV-028, SPO-Xparty-INV-025).
* An approved request is answered again with the stored response. It is never signed twice (SPO-Xparty-INV-017).
* One party's undecided requests are bounded (SPO-Xparty-INV-022).

**`ReplayLog`**: the ids of accepted messages until they expire, written in the transaction of the effect (SPO-Xparty-INV-007).

### Mail

**`Outbox`** (root), of `OutItem`s identified by the message id: a sealed envelope on its way to one peer. What it is about is a `Subject` that Mail compares and never reads; how it may go are three rules given when it is queued: `NeverOverNetwork`, `SealedByOldIdentity`, `AnswerSettles` (SPO-Xmail-INV-871).

| State | Entered by |
| --- | --- |
| `Waiting` | queued; an attempt without an acknowledgement stays here with a later retry |
| `Written` | written to a file: done, nothing more is known |
| `Delivered` | the recipient's device acknowledged it, or its answer arrived |
| `Declined` | the recipient's operator, or a check on their device, answered no |
| `Expired`, `Withdrawn` | its time ran out; its session closed first |

An item that a holder keeps a copy of is still `Waiting`: held is not delivered (SPO-Xmail-OUT-003).

* An item is never sent after its time, and never disappears without being said (SPO-Xmail-INV-001, SPO-Xmail-INV-002).
* No word claims more than this device knows (SPO-Xmail-OUT-001).
* Items for one peer leave in the order they were queued (SPO-Xmail-INV-003).

**`Inbox`** (root), of entries identified by the message id: one entry however often and by whatever way a message comes, committed with its effect before the acknowledgement (SPO-Xmail-INV-005), and bounded for each party (SPO-Xmail-INV-006).

**`HoldBook`** (root): the grants by which one peer keeps sealed items for another. A holder is used only when the sender, the holder and the recipient each allowed it (SPO-Xmail-SEC-006). `HeldItem`s have quotas (SPO-Xmail-INV-021), and holding extends no life (SPO-Xmail-INV-020).

**`PeerRoute`** (read model): when a peer was last online.

A running `spo session` or `spo serve` is a process over Mail and the Peer link. It decides nothing and owns no record (SPO-Xmail-SEC-003, SPO-Xmail-SEC-004).

### Peer link

**`PeerSession`** (root, identified by the pair of fingerprints, in memory only): the one live connection to a peer. The lower fingerprint dials first, and of two connections that crossed both sides keep the same one (SPO-Xpeerlink-INV-201, SPO-Xpeerlink-INV-202). A connection grants nothing: each envelope is judged by itself (SPO-Xmail-SEC-002).

### Workspace state

**`State`** (root, identified by the workspace id): the pointer to the current sealed copy when the workspace is kept in the operator's object store ([Xstate](../extensions/Xstate.md)).

* A writer claims the pointer before it reads what it builds on, and every later write is conditional on that claim (SPO-Xstate-INV-002).
* The pointer names a copy only after the copy was stored (SPO-Xstate-INV-004).
* There is one writer at a time (SPO-Xstate-INV-003). A process that stays open writes in turns (SPO-Xstate-INV-010), and one session runs for each workspace (SPO-Xstate-INV-012).
* A computer refuses a state older than the newest it has seen (SPO-Xstate-SEC-001).

## Domain events

Events are the seam for audit, projections and multi-party coordination. Each is emitted by the aggregate that changes, after the `Store` commit.

| Event | Emitted by | Consumers |
| --- | --- | --- |
| `KesKeyGenerated(pool, n)` | `StakePool` | audit; KES expiry projection |
| `OperationalCertificateIssued(pool, n, counter, startPeriod)` | `StakePool` | export to block producer; audit |
| `TransactionConfirmed(body hash)` | use case | audit (the human approval record) |
| `TransactionSubmitted(txId)` / `TransactionQueued(bundle, n)` | `Submitter`, `TransferBundle` | `PendingUpdate`, history |
| `KeyExported(keyRef, destination, reason)` | `Vault` | audit (mandatory) |
| `SnapshotTaken(bundle, tip)` | `TransferBundle` | offline machine |
| `PartyEnrolled`, `PartyRevoked`, `ScopeChanged`, `IdentityRotated` | `PartyRegistry` | `SigningSession` (open slots), `Outbox` (undelivered items), `HoldBook` (grants), Peer link (admission) |
| `RequestQueued(session, slot, party)` | `SigningSession` | `Outbox`; audit |
| `ResponseAccepted(session, slot)` / `SessionCompleted` / `SessionClosed(outcome)` | `SigningSession` | submission; notices to the parties that were asked |
| `RequestReceived`, `RequestApproved`, `RequestRefused` | `SigningRequest` | audit; `Outbox` (the answer) |
| `ItemDelivered`, `ItemExpired`, `ItemHeld` | `Outbox` | the running session; audit |
| `EnvelopeRefused(reason)` | any receiver | audit; a sender is named only when its signature verified (SPO-Xparty-INV-006) |

The Go implementation has no event bus: a consumer is called in the transaction of the emitter, and the audit log is the record of the event (`party-enrolled`, `request-received`, `outbox-item-delivered` and so on). It is two logs, so that refusals cannot push out decisions (SPO-Xparty-INV-023).

## Read models

These are projections the UI shows and nothing writes back: balances (`01_queryAddress`), KES expiry and opcert validity (`04e`), pool, DRep and committee on-chain status (`05e`, `21c`, `23d`), vote tallies (`24c`), asset registry state (`12b`).
