# ADR 0016: One binary, peer-to-peer mail, no relay service

Status: accepted by the owner's direction, 2026-12-22. It supersedes [ADR 0013](./0013-tailnet-relay-and-mailbox.md) and [ADR 0015](./0015-stateless-relay.md), replaces the relay parts of [ADR 0014](./0014-wallet-key-identity-for-the-relay.md) while keeping its wallet-signed statement, and amends [ADR 0006](./0006-chain-access-providers.md) (Blockfrost) and [ADR 0012](./0012-server-backup-and-deployment.md) (decisions 1, 8, 11 and 13). Work package 1 (the removal of the relay) and work package 7 (Ogmios in place of Blockfrost) are built; the rest is not. Each work package names the issue that tracks it.

## Context

The owner's direction, in short:

* Stake pool operators need a secure and very easy way to connect and work together on the usual pool tasks.
* The product is **one binary**. It is client and server at once. An operator starts it on their own computer and works alone, and at will opens a session with peers over tailcat, with a mail-like inbox and outbox.
* **No point of centralisation.** The separate relay service goes away. Mail for a peer who is offline waits in the sender's outbox with a time to live, and is delivered when the peer is reachable. A peer may also run the same binary in service mode so that it is reachable all the time.
* A private relay may be used for the connection.
* The binary is **stateless**: state comes from an adapter.
* Blockfrost is sunset. Use Demeter where a hosted provider is needed.
* Hexagonal architecture, with the bounded contexts and aggregates modelled on purpose.
* Prefer the standard library. Use a module only for what is hard or risky to write.

What exists today (commit 1278acc):

* `spo`, the operator's binary, with a sealed local store, a command tree and a TUI generated from it.
* `spo-relay`, a second binary: a store-and-forward mailbox that every device dials. About 22 000 lines of production code and 31 000 lines of tests exist only for it, plus a wallet-key identity scheme (ADR 0014) used there for admission and routing at the relay, plus an object-store back end and Kubernetes manifests (ADR 0015).
* A direct tailcat path (`party serve`, `party connect`) where a coordinator listens and a signer dials. Both must be online together. Addresses flow one way, from coordinator to signer.
* An outbox in the workspace store. Every item already has an expiry (`OutItem.Expires`): 7 days at most for a signing request, 30 days for anything.
* Chain providers: a local node, Koios, and Blockfrost as the second, independent provider that the cross-check rule of ADR 0006 needs.

## Decision

### 1. One operator binary

`spo` is the only program an operator runs. `cmd/spo-relay` is deleted, with every package that only it links, its Kubernetes manifests, its documents and its specification extensions.

`spo-node-keys` stays a separate program. It is not something an operator runs to collaborate: it runs on the block-producer host, and it is the only code allowed to write a plain KES or VRF key (ADR 0011). Folding it into `spo` would put a plaintext key writer into the binary whose build graph proves it has none. This is a correction to "single binary", recorded here so the owner can overrule it.

**Overruled by the owner, 2026-12-22 (issue #78).** `cmd/spo-node-keys` is gone. The helper is `spo node-keys`, a package of its own that the first statement of `main` runs. What that keeps and what it gives up is in [ADR 0011](./0011-key-custody-and-unlock.md#amendment-one-binary), amendment "One binary".

### 2. Bounded contexts

The contexts below are the map for all later work. A context owns its aggregates and its language. Contexts talk through ports, never through each other's packages.

| Context | Aggregates (root first) | Owns |
| --- | --- | --- |
| **Custody** | Workspace (unlock slots, policy), Key | Who may use which key, and how the store unlocks. No network. |
| **Pool operations** | Pool, StakeAccount, Wallet, GovernanceAction, TransactionPlan | What an operator wants to do on chain. Builds a plan before any effect. |
| **Chain access** | none (anti-corruption layer) | Reading and submitting through providers. Three-valued readings and the cross-check rule. |
| **Collaboration** | PartyRegistry (Party, Scope), SigningSession (Request, Response), Rotation | Who the peers are, what each may ask, and the state of each request. |
| **Mail** | Outbox (OutItem), Inbox (Entry), HoldBook, PeerRoute | Getting a sealed envelope to a peer: queue, time to live, retry, acknowledgement, and the replay log. Knows nothing about what an envelope means. |
| **Peer link** | PeerSession (one live connection) | The tailcat engine: one node identity, admission, limits, the stream. Knows nothing about envelopes beyond their size. |
| **Workspace state** | State (Claim), Checkpoint | Where the workspace is kept and which device may write it: place, claim, turn, lease and retirement (decision 6), and its sealed copies. Sees sealed bytes only. |

Two of these are new as named contexts. When this was decided **Mail** was spread over `app/multisig` (the outbox) and the relay client, and **Peer link** was two separate objects (`tailcat.Server`, `tailcat.Client`) plus the relay's stream stack. Collaboration depends on Mail through `envelopeport.EnvelopeSender`, `EnvelopeReceiver` and `EnvelopeAcker`, which stay as they are. Mail depends on Peer link through a new narrow port (decision 4).

**As built** (from the [architecture audit](../../development/architecture-audit.md); the decision above is unchanged, and `internal/archtest` holds the map and counts what is left to do):

* **Workspace state** is the row this table lacked. Decision 6 made it a context of its own, with its own aggregate, ports and words. Bringing in an upstream directory (`app/workspace`) is a small context beside it.
* **The PartyRegistry is the root for changes** (`party.Registry`): the enrollment, the scope, the wallet proof and the link card of a party are one record, and each is changed by its own method against the whole set.
* **Mail has its aggregate.** The outbox is `domain/mail.Outbox`, the only thing that changes an item; `app/mail` has its use cases and `ports/mailport` its repository. Collaboration queues an envelope through them with the writer of its own transaction, so the envelope commits with what caused it. The items still hold facts about what an envelope means (its collection, its slot), as the stored form has them. Holder peers are `app/holding`.
* **Collaboration is three use-case packages beside the registry's**: `app/multisig` (the coordinator and the signer), `app/freshproof` and `app/idrotation`. The audit log between parties is `domain/party`'s, over `ports/partylog`.
* **The signing session was in the pool descriptor**, so Pool operations and Collaboration depended on each other: debt D1 of the audit, the last one between contexts. It is an aggregate of its own since (`domain/signing`), and the decoded transaction that both show a person is `domain/txview`.
* **`app/session` is a process manager of Mail**, not a context: it joins presence to the queue and owns no record. The wallet proof is a part of Collaboration.
* **Chain access** has the hosts of the operator's choice behind it ([Hosts](../../reference/hosts.md)).

### 3. Mail without a relay

**Delivery is direct, peer to peer.** A sealed envelope (ADR 0005, unchanged) travels straight from the sender's device to the recipient's device over a tailcat tunnel. Nothing in between can read it, and nothing in between stores it.

**The sender's outbox is the queue.** An envelope stays in the outbox until the recipient acknowledges it or it expires. Expiry is the one already in the item. An expired item is not sent any more; it stays listed as expired and the operator is told. (First written as "is dropped"; see the design as built.) The limits of ADR 0005 stay: 7 days for a signing request and never past the transaction's own time to live, 30 days for anything else.

**Acknowledged delivery.** Today a network send is marked delivered after one successful write, except signing requests. With no relay to hold mail, every envelope type stays in the outbox until the recipient's device answers with a signed-for acknowledgement of that envelope's hash. A repeat is harmless: the replay log already refuses it or re-answers it.

**When does mail move?** Whenever the two peers are connected. Three ways to be connected, all the same code:

* **A session.** `spo session` (and the TUI) brings the peer link up, connects to every enrolled peer that is reachable, flushes the outbox, receives, and stays up until the operator ends it.
* **Service mode.** `spo serve` is the same loop without a terminal, meant for a machine that stays on. It makes this device reachable whenever peers come online. It needs an unlocked workspace, so it starts with an operator present (passphrase, security key, or Vault/KMS inside a composite slot); there is no unattended unlock (ADR 0012 decision 12 stands).
* **Any command that needs peers** may bring the link up for its own duration.

**Honest limit.** If two peers are never online at the same moment inside the time to live, the message does not arrive. That is the price of having no third party. It is acceptable because a signing request already expires in days, and because one peer of a group running `spo serve` removes the problem for mail to and from that peer.

**A better shape than a relay, deferred: a holder peer.** A group may want mail to move between two peers who never overlap. The answer that keeps "no centralisation" and "one binary" is that any peer in service mode may *hold* sealed envelopes addressed to another member of its own party registry, and hand them over when that member connects. It is the same binary, it is chosen by the group, it is one of them, and it can read nothing it holds. This is not built in the first stage. It is tracked as its own issue and needs its own short design (quotas, who may hold for whom, and what the holder learns). *That design is [ADR 0017](./0017-holder-peers.md), and it is built.*

**The cold-key rule stands.** A pool cold key never signs over a network transport (ADR 0005). A carried file stays the only path. "Work entirely remotely" therefore excludes cold-key signing by design. This is a correction to the instructions, and it is deliberate.

#### Mail design as built

Built 2026-12-22 (issues #35 and #46; [Xmail](../../../spec/extensions/Xmail.md)).

* **Where it is.** `domain/mail` holds the states, the limits and the exact words of a status. `app/mail` holds the inbox and when each peer was last online. `app/session` is the loop, over `ports/peerport` only. The outbox is `domain/mail`'s aggregate with its use cases in `app/mail` (it was in `app/multisig` at first); requests and answers are queued in the same transaction as their effect, and `multisig.Desk` takes every envelope of either role.
* **An expired item is kept as expired**, for 30 days, and never sent. This corrects the first text above.
* **The acknowledgement** is the one of the link (decision 4): it means that the recipient's device committed the envelope, or refused it for good. A device that cannot take it now declines, and the sender keeps it.
* **Order.** One item at a time for each peer, in queue order. One that is not acknowledged holds back only later items of its own type, so a request that a signer cannot take now does not hold up a message.
* **A session cannot sign.** It gets a signer directory without signing operations and a gate that always refuses. Approval is a separate command, beside the session.
* **Rotation** is the one message that cannot wait for a session: after it the peer does not know this device. `party rotate --link` hands it over first.
* **Wallet revoke** is applied on arrival, because the wallet's signature is its authority and it only removes trust. A newer binding needs the typed fingerprint again.
* **`party serve` and `party connect`** are deprecated and kept for invitations made before link cards.
* **In the TUI** the session runs in the background, with live lists of the inbox, the outbox and the peers; commands use the workspace that it holds ([ADR 0009](./0009-tui.md#a-session-in-the-background-as-built-2026-12-22)). A session and the commands beside it share one open workspace in one process. Two processes take turns, on a bucket too (decision 6).
* **Bundles are withdrawn (2026-12-22).** ADR 0005 named an envelope type `Bundle` for the air gap between two machines of one operator, and no use case ever made or took one. It is removed from the code and the spec, and its name is not used again. Several envelopes in one delivery with one acknowledgement would add nothing: a session already sends everything that waits for a peer, one after the other, and each item has its own acknowledgement, so one that is refused or cut off does not hold back the rest. A chain snapshot from another machine may not be the signer's view of the chain anyway (SPO-Xparty-PR-005), and a computer with no network has no link: it uses the transfer file and the witness file.
* **Taking an item out of the outbox** is `spo outbox remove ID` (SPO-Xmail-IF-063).
* **Not confirmed on separate machines** (issue #44): all of it ran in one process, over a local DERP server at most.

### 4. Peer link: one engine, symmetric peers

* **One tailcat engine for each running `spo`.** Two engines with one node key make the device unreachable, so the listener and all dialers share one engine. This is the main new piece of engineering.
* **Symmetric.** Every party may listen and dial. The coordinator and signer roles stay roles of the Collaboration context; they stop deciding who opens the connection. For each pair, both sides try; the link keeps one connection for each peer (the newest wins, as today).
* **Addresses flow both ways.** Enrolment exchanges, for each party, its signed identity document and its sealed tailcat address. The one-way invite is replaced by a mutual one. An address stays a secret that grants connectability only (concern T4); authorisation never rests on it.
* **Admission, three layers, as ADR 0005 has them.** The tunnel admits only node keys of active enrolled parties and refuses to start with none (concern T2). The first frame is a fresh signed Hello bound to the node key (concern T3). Every envelope is then checked end to end by the recipient.
* **A private relay for the connection.** This means the tunnel's packet relay (DERP), which carries only WireGuard ciphertext when two devices cannot reach each other directly. `[tailcat] derp_map_url` already lets a group point at its own. It is documented as a first-class option. It is not a mailbox and holds nothing.
* **The port.** Mail sees the link as: connect to a party, report which parties are connected, send bytes to a connected party, receive bytes with the authenticated party they came from. No tailcat type crosses the port.
* **Limits** stay those of the direct path (frame 1 MiB, connection and rate bounds), checked before allocation (concern T7).

The relay's stream stack (`adapters/tailcat/stream`) was written later and more carefully than `tailcat.Server` and `tailcat.Client`. The work package decides which to build on and deletes the other.

#### Peer link design as built

Built 2026-12-22 (issue #34; requirements 201 to 205 of [Xpeerlink](../../../spec/extensions/Xpeerlink.md)). It keeps the decision, symmetric peers and one connection for each pair, and **corrects its first point: there is not one engine.** tailcat (v0.7.0 then, and v0.8.0 now) has no engine that both listens and dials.

* **What was proved first** (`adapters/tailcat/peertunnel/proof_test.go`, real engines, in-process DERP). Three devices in one process, each with one listening engine and one dialling engine for each other device, exchange data in all six directions at once, because no two engines share a node key. The control: a device that dials under its listen key silences its own listener.
* **Keys.** The listen key is the node key of the identity document. The key for dialling a peer is derived (HKDF-SHA256) from the device's own node private key and the peer's **listen node key**. The first proposal used the peer's fingerprint; the listen key is what an engine dials and it survives a rotation of the identity, so cards stay good. `party rotate --tailcat` replaces it on purpose, and then the announcement of the rotation does what a new card would (SPO-Xpeerlink-INV-208).
* **The link card** replaces the one-way invite. It carries the address, the listen key and the dial key for one recipient, sealed to that recipient. Because it is sealed and pairwise, the recipient's identity must be known first, so mutual enrolment was **three files**. **Changed 2026-12-22 (journey finding J2-2):** a card may be made for nobody in particular (format 2), signed and not sealed, so meeting a peer is one card each way; it also carries the standing wallet proof and, on request, public stake keys. The price is that its link address is readable (SPO-Xpeerlink-OUT-205); `--for` keeps it sealed. The dial key is now derived from the X25519 secret the two node keys share, so that a device knows the key its peer dials with without being told; cards exchanged before this must be exchanged again. Old invitations keep working with `party connect`, and give the link an address to dial.
* **Who dials.** Both may. The lower fingerprint dials at once and the other after 10 s, so one address in either direction is enough. Crossing connections: both sides keep the one the lower fingerprint dialled; from one dialler, the newest. "Newest wins" alone does not converge when two connections cross. The strict rule "only the lower dials" was rejected: it fails when only the other side can get through or holds an address.
* **Admission** is the three layers above, with a Hello from **both** sides, each naming both node keys of the tunnel. All pairs that enrolled each other share the listener's one pre-shared key, as before; it admits nobody.
* **Acknowledgement.** The recipient's link returns the envelope's hash on the authenticated connection once its handler is done. It is not itself signed (decision 3 says "signed-for"): the two signed Hellos bind the connection, and nothing consumes a proof for third parties.
* **The wire is gRPC** since 2026-12-22 ([ADR 0018](./0018-grpc-between-spo-processes.md)): the Hello comes before HTTP/2 and the frames of this design are gone. Admission, acknowledgement and who dials are as described here.
* **Stack.** Built on `adapters/tailcat/stream`: `ports/peerport` (the port), `domain/peerlink` (the session rules), `adapters/peerlink` (the protocol, over any `streamport`), `adapters/tailcat/peertunnel` (engines and keys), `app/peerlink` (cards, Hellos, roster), `test/fakelink`. `tailcat.Server` and `Client` are **not deleted yet**: the deprecated `party serve` and `party connect` run on them, for old invitations. The three exclude each other by a lock.
* **Costs and limits.** One engine for each peer dialled (its UDP sockets and memory; not measured). Revoking a party rebuilds the listener, which briefly ends the inbound connections of the others. After an unclean restart of one side the pair can take up to 45 s to notice.
* **A private relay from the same binary** (built 2026-12-22, [Xrelay](../../../spec/extensions/Xrelay.md), [how-to](../../how-to/run-a-private-relay.md)). `spo relay serve` is a DERP and STUN server. The server code of tailscale.com was already in the module graph: no module was added, and the release binary grew by 1.0 MiB (57.9 to 58.9 MB). It is not the relay that this ADR removed: it has no mail, no accounts and no workspace, and holds one file.
  * *Not an open relay.* It serves the tunnel keys that its operator admitted. The server library asks only a URL, so the gate is a URL scheme that this process registers and answers itself; nothing listens for it, and it fails closed.
  * *One line for a member.* The address carries the hash of the certificate, so there is no map document, no certificate authority and no ACME. Rejected: serving the map over HTTPS (it needs a certificate that the fetcher trusts), and the upstream `derper` beside `spo` (a second binary, and its access control asks a tailscaled or a web service).
  * *A member vouches for its peers.* A device calls each peer under another key, which only the two of them can work out. So a pass names the listen key of its maker and the keys its peers call it under. The price: a new pass after each enrolment, and after a revocation one from everybody who revokes.
  * *It starts unattended*, unlike the workspace: its file is not sealed, and opens nothing.
  * *Still no central point.* An address names the relay of its owner, so members may use different ones, and changing to another is new cards, not new identities.
* **Not confirmed on separate machines** (issue #44): everything above was run on one computer, over a loopback DERP server; since 2026-12-22 also with every operator and the relay in a process of its own (`TestProcs...` in `cmd/spo`), and between networks simulated with Linux namespaces (`TestNetlab...`): NAT traversal with an ordinary and a port-randomising NAT, no UDP, a change of address and a relay restart ([Networks](../../development/real-service-tests.md#networks)). Still open: real NATs and middleboxes, public DERP servers, several engines of one host behind one NAT, sleep, and long idle periods.

### 5. Identity and proof of authenticity

Two things are kept apart: who a device is, and which wallet stands behind it.

**Device identity.** The party identity of ADR 0005 is unchanged: an Ed25519 signing key and an X25519 encryption key for each device, enrolled by comparing fingerprints out of band. It seals and signs every envelope.

**Wallet proof.** A peer proves which Cardano wallet they are by signing a statement with that wallet's private key, and the other peer verifies it. This is the wallet-signed binding of ADR 0014, kept and given a new purpose. In ADR 0014 it admitted a device to a relay; here it is shown to a human and checked by their device, and no third party is involved.

* The statement is a CIP-8 message signed by the wallet key. It names the device fingerprint and a validity window, so a proof made for one device cannot be replayed for another, and an old proof runs out.
* A fresh proof may be asked for at any time: the verifier sends a random challenge inside a sealed envelope and the peer returns a signature over it together with both fingerprints. This shows the peer holds the key now, not only when the card was made.
* A proof never grants authority. What a peer may ask stays decided by the scope the operator gave that party (ADR 0005). A proof answers "is this the wallet I think it is", nothing more.
* A hardware wallet signs the statement on the device. Until a real device is available this runs against the stand-in.
* Pool cold keys never sign a proof.

**What is shown for a peer.** For each enrolled party, in the command output and the TUI:

| Shown | Source | Trust |
| --- | --- | --- |
| Device fingerprint | The identity document | Compared out of band by the operator |
| Wallet address and key hash | The verified proof | Proven by signature |
| Wallet type | Derived from the address and, for scripts, from the chain | See below |
| Ada handle | The handle directory (`adapters/adahandle`) | A lookup, not a proof: shown only when the handle resolves to the proven address, and marked as "from the directory" |

**Wallet types.** The type is worked out, never taken from the peer's word:

| Type | How it is recognised | Can it be proven by signature |
| --- | --- | --- |
| Key wallet, software | Payment or stake credential is a key hash; signed by a software key | Yes |
| Key wallet, hardware | As above, and the proof says it was made on a device. This part is the peer's claim and is labelled as such | Yes |
| Native script: multi-signature | Credential is a script hash; the script, read from the chain or supplied by the peer and checked against the hash, is a native script with `all`, `any` or `at least` | Yes, when enough of its keys sign to satisfy the script. Fewer signatures are shown as "partly proven, n of m" |
| Native script: time-locked | Native script with a time bound | As multi-signature; the time bound is shown |
| Smart contract (Plutus) | Credential is a script hash and the script is Plutus | No. Nobody holds a key for it. It is shown as a contract and never as proven |
| Unknown script | Script hash whose script cannot be obtained | No. Shown as "script, not identified" |

An ada handle is looked up in both directions where the directory allows: the handles held at the proven address, and, when the operator types a handle to find a peer, the address it resolves to. A handle that does not match the proven address is shown as a mismatch, not hidden.

**What is removed from ADR 0014.** The relay registry, the tombstones and the revocation table that a relay kept, relay login, routing by wallet key, and quotas by wallet key. Removing the table removes its exhaustion problem.

*Amended 2026-12-22, during work package 1.* The owner requires that peers prove who they are to each other by a message signed with a wallet key. The client half of ADR 0014 is therefore kept as that proof: a payment or stake key signs a binding of the device, and a peer verifies it at enrolment and at a rotation (`domain/walletproof`, `proofkey`, `peerproof`, `app/proofsign`, `ownproof`, `party bind`, the `--binding` flags, the specification extension `Xwalletproof`). What is removed is the registry, the routes, the login and the delivery of revokes. This also replaces the second item of "What is removed" where it lists those packages.

*As built, 2026-12-22 (issue #45).* 

* **Names.** `domain/relaybind` is now `domain/walletproof`, `relaywallet` is `proofkey`, `relaypeer` is `peerproof`, `app/relaybinding` is `app/proofsign`, `app/relayself` is `app/ownproof`, and the specification extension `Xrelaybind` is `Xwalletproof`. The signed text `spo-relay-binding-v1`, the record kind `relay.own` and the stored key `relay` keep their names, so existing proofs and workspaces stay readable.
* **Two proofs.** The *binding* (`party bind`) is signed in advance and given at enrolment. The *fresh proof* (`party challenge`, `party prove`) signs `spo-wallet-proof-v3`: the network magic, a random number of the verifier, both devices, the wallet and a window of at most 24 hours. It travels as two sealed envelope types. Neither gives a peer any right.
* **Wallet types** follow the table, with one difference: a script is always supplied by the peer and checked against its hash. Reading it from the chain is not built, so "script, not identified" means that the peer did not supply it. A time-locked script is judged at the slot of the chain tip; with no tip (offline) it is not proven.
* **Shared wallets.** Other members sign on their own machines with `party cosign`, which needs their own copy of the script.
* **Hardware keys** sign through `cardano-hw-cli message sign` on a Ledger or a Keystone; a Trezor user prints the text and imports the answer. Not confirmed on a real device.
* **Ada handle.** The handles held at the proven address are read from the outputs at that address (Koios, Ogmios or the node), not from the handle directory. That names a chain source and lets a second provider contradict it. Typing a handle to find a peer is not built.

### 6. Stateless binary, state behind adapters

"Stateless" is taken to mean: the binary holds no state of its own, and every piece of state is reached through a port whose adapter is chosen by configuration.

* **Today** every piece of operator state is already behind `ports.Store` and `ports.Vault`, except `spo.toml` (non-secret settings) and a few lock files. There is one production adapter: a sealed SQLite file in the workspace directory.
* **Decision.** The store adapter is selected by a location, not assumed. A second adapter keeps the sealed workspace in an S3-compatible object store, so an operator can start `spo` on any computer and fetch their state. It reuses the strict S3 client and the single-writer lease written for the stateless relay, which are kept for this purpose.
* **Correction.** A remote store read and written from several devices at once is the multi-device problem of ADR 0012 stage 5, which is blocked on a formal model. The first remote adapter is therefore **single writer**: one device holds the lease, others open read-only or wait. That limit is stated in the command output, not hidden.
* **Not centralisation.** The bucket belongs to the operator. It holds only sealed bytes. It is the operator's own disk in another place, not a shared service between operators.

**As built (2026-12-22, issues #39, #40, #47).** Spec: [Xstate](../../../spec/extensions/Xstate.md).

* *Location.* `--store`, `SPO_STORE`, `[store]` in `spo.toml`, else the workspace directory, where nothing changed and nothing is migrated. Only `cmd/spo/location.go` decides which place it is, with `adapters/location` (its text, and the directory of this computer) and `adapters/objstate` (the bucket), which nothing else imports; architecture tests hold it so.
* *What stays outside the store port, and why.* `spo.toml` stays on each computer: it names the network, the servers and the unlock backend, so it is a trust anchor and must not come from the place it judges. The head file and the lock file go with the sealed file. For a bucket the head file becomes this computer's record of the newest state it saw; it is only useful where the bucket cannot change it.
* *The aggregate.* The remote state is a small pointer (which sealed copy is current, whose claim it carries) beside sealed copies that are written once. Overwriting one object in place was rejected: an ETag may be a hash of the bytes, so a writer cannot fence the one before it without changing bytes, and a workspace file cannot be changed without opening it.
* *Fencing.* A writer holds the lease and then claims the pointer by a conditional write before it reads the copy. Every commit is conditional on that claim, so a writer that lost its lease cannot commit, whatever its clocks say. The lease only keeps writers from wasting work; the claim is what is safe.
* *Commit.* The store publishes every commit before it reports success. One that is refused ends the command and throws the working copy away; one whose answer is lost is looked up, and reported as unknown when that does not settle it.
* *Freshness.* The generation counter is the head of the sealed audit chain. A computer refuses a state that does not contain the newest head it saw. **A computer that never saw the workspace cannot detect an old state**; it says so, and `store attach --head` closes the gap. Two computers shown two histories by a hostile bucket find out only when one is shown the other's.
* *Policy.* A `standard` workspace is refused, as for the backup sink (ADR 0012, owner question 8).
* *A session and the other writers (issue #57).* First built with the lease held for the whole of a session, which kept every other writing command out, on the same computer too, against decision 3. Now a session takes turns: it is the writer only while it stores a batch, and takes over what others changed in between. Weighed against a hand-off, where a command finds the session of its computer over a local socket and works through its open handle: that would give another process a way to an unlocked workspace, needs its own proof that the operator is there, and does nothing for a second computer. Turns need no new channel and no new authority: each writer opens the workspace with its own credential and is fenced as before. The price is a passphrase or touch per command (finding J3-1), as beside a session on a local file; the TUI, one process, asks less.
* *Batches.* What a session writes in a turn is one upload. A peer gets its acknowledgement after that upload, so "delivered" means stored in the bucket. Each peer has a share of envelopes, and a smaller one for those that change nothing (SPO-Xmail-SEC-020).
* *One session.* A second small lease, `session`, says where a session runs. It keeps order; the claim on the pointer keeps the state safe.
* *Leftover copies* are deleted only by a computer that knew the workspace before, only from generations before the claim it found, and only after 7 days.
* *Conditional writes* are tried at a move, at an attach, before a session starts and at every claim.
* *A signed checkpoint* (issue #21, `store checkpoint`) beside the state: every computer refuses a state that does not contain it, and a new one can ask for it with the pin of the key (ADR 0012, notes of stage 5).
* *Not built.* Object Lock or a second store as a witness of freshness; a cache for work without a connection; `init` and `store restore` straight into a bucket; more than one writer. Confirmed on SeaweedFS and LocalStack ([real-service tests](../../development/real-service-tests.md)); not on AWS, R2 or GCS (issue #13).

### 7. Chain access: Demeter replaces Blockfrost

* The Blockfrost adapter, its configuration section, its commands and its tests are removed.
* The second, independent provider becomes **Demeter**, reached through its hosted **Ogmios** (JSON-RPC over HTTPS). That choice needs only `net/http` and `encoding/json`; UTxO RPC would need a gRPC stack. The adapter is named for the protocol (`adapters/ogmios`) and Demeter is a preset of endpoint and authentication, so a self-hosted Ogmios works the same way.
* Koios stays the light-mode provider. The cross-check rule of ADR 0006 is unchanged: a reading that is harmful if false needs two independent providers that agree, or the operator's explicit `--single-source`.
* **Not confirmed.** This environment cannot reach Demeter. The adapter is written against the published Ogmios v6 interface and tested against recorded shapes. Running it against the live service is an open issue, and the adapter says so until then.

### 8. Dependencies

Rule: the standard library first. A module is justified only where writing the code ourselves would be a security risk or a large body of work: the tunnel, authenticated encryption formats, CBOR, the Cardano ledger and protocols, locked memory, the embedded database, and the terminal UI. Everything else is replaced or removed. The audit and its results are tracked in their own issue and written up in `docs/development/dependency-review.md`.

## What is removed

* `cmd/spo-relay`; `app/relay`, `app/relayhost`; adapters `bindingstore`, `mailboxstore`, `objmailbox`, `objregistry`, `relayconfig`, `relaydir`, `relaystore`, `webidentity`, `mailbox`, `relaylock`.
* The relay side of the wallet-key identity: `domain/peerproof`, `relayregistry`, `relayconf`; `app/ownproof`, `relayroutes`, `relayloop`; `ports/relayport`; the `party relay` commands for login, routes and relay revocation; the TUI relay session. The wallet-signed statement itself (`domain/walletproof`, `proofkey`, `app/proofsign`) is kept as the wallet proof of decision 5 (renamed, see the "as built" note there).
* `deploy/kubernetes/relay`, the relay how-to and reference pages, the specification extensions `Xmailbox`, the relay parts of `Xwalletproof` (the statement and its verification stay) and the relay parts of `Xobjstore`.
* `adapters/blockfrost` and everything that names it.

## What is kept from the relay work

* `adapters/objstore/s3client` (strict S3 client, standard library only), `adapters/objlease` (single-writer lease) and `test/s3stand`: for the remote store adapter and for backups.
* The stream stack and `test/fakenet`, if the peer-link work package builds on them.
* The parts of `domain/mailbox` that the acknowledged peer protocol reuses (framing, hash, bounds).

## Work packages

| # | Package | Depends on |
| --- | --- | --- |
| 1 | Remove the relay service; keep the wallet-signed statement as the peer proof; keep the build and tests green | none |
| 2 | Replace Blockfrost with the Ogmios adapter and a Demeter preset | none |
| 3 | Dependency and security review; standard-library replacements; upgrades | none |
| 4 | Peer link: one engine, symmetric listen and dial, mutual address exchange | 1 |
| 5 | Mail: acknowledged delivery, outbox time to live surfaced to the operator, `spo session`, `spo serve`, inbox and outbox commands and TUI screens | 4 |
| 6 | Store location and the single-writer object-store adapter | 1 |
| 7 | User journeys: documented end to end and each one run as a test with two or more in-process peers | 5 |
| 8 | Holder peer (design first: [ADR 0017](./0017-holder-peers.md)) | 5 |
| 9 | Independent security review of packages 4 to 6 and 10 | 4, 5, 6, 10 |
| 10 | Wallet proof between peers, fresh challenge, wallet types and ada handles; shown in the commands and the TUI | 1, 5 |

## User journeys this must serve

1. **Start alone.** Install one binary, `spo init`, unlock, do pool work with no peer and no service.
2. **Meet a peer.** Each side exports an identity card; they compare fingerprints out of band; each enrols the other. One exchange carries identity, address and wallet proof in both directions. Each side sees the other's proven wallet, its type and its ada handle if it has one.
3. **Open a session.** `spo session` or the TUI: see who is online, see the inbox and the outbox with each item's remaining time.
4. **Ask and answer.** Queue a signing request; the peer reviews and approves or refuses; the answer comes back; the transaction is completed and submitted.
5. **Peer offline.** The request waits in the outbox with a visible time to live, leaves when the peer comes online, and the operator is told if it expires.
6. **Always reachable.** Run `spo serve` on a machine that stays on.
7. **Any computer.** Point `spo` at the operator's own object store and work from there, one writer at a time.
8. **Cold key.** Carry a file, as today.
9. **Check a peer.** Ask a peer for a fresh proof at any time and see the result.
10. **Lose a device.** Revoke the party in each registry; rotate the identity.

## What is not confirmed

* That one tailcat engine can serve a listener and several dialers at once. The upstream library makes no stability promise (concern T1).
* Everything about Demeter's live service.
* Every hardware wallet and security key path. These stay behind the existing stand-ins (`test/hardware/fakehw`, `fakefido`, `test/fakesk`) until a real device is available.
* What "function like Rex or Herdr" asks for in detail. It is read here as: one binary, started locally, with an optional long-running service mode and a terminal UI that attaches to the same command tree. The owner should correct this if it means more.
