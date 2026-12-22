# Architecture decision records

Decisions for the Go reference implementation (`spo/`). Each record closes concerns listed in [Go reference implementation: concerns](../../development/go-reference-implementation-concerns.md). A record is changed only by a later record that supersedes it.

| ADR | Decision | Closes |
| --- | --- | --- |
| [0001](./0001-go-binary-beside-the-workbench.md) | The Go binary `spo` sits beside the Python `workbench` | C1 |
| [0002](./0002-architecture-and-dependencies.md) | Package layout, dependency rule and third-party libraries | C6, X4, U1, T1 (part) |
| [0003](./0003-vault-and-store.md) | Sealed single-file store: ciphers, key slots, record format, backup | E1, E2, E3, S1, S3 (part) |
| [0004](./0004-data-classification.md) | What is sealed and how each class is handled | E5 |
| [0005](./0005-party-envelope-and-signing-policy.md) | One signed and encrypted envelope for every transport; which keys may sign remotely | T3, E7, M6, M7 (part) |
| [0006](./0006-chain-access-providers.md) | Chain access over HTTP and gRPC providers, and trust in their answers | N1, N2, N4 |
| [0007](./0007-native-first-with-blink-labs.md) | Native first with Blink Labs' Go libraries; cardano-cli becomes the test oracle | X2 finding; amends D2 |
| [0008](./0008-capability-typed-ports.md) | One workflow; adapters declare capability in types, checked at compile time and before any effect | M5; basis for M4, X6 |
| [0009](./0009-tui.md) | The TUI is a second driver of the same command tree: menus and forms generated from it, prompts as modals, secrets on private pipes | U1, U2 |
| [0010](./0010-object-identity.md) | **Accepted.** Objects are identified by hash, names are labels; a key reference carries no holder | closes the name-binding class behind the Xmulti import limits |
| [0011](./0011-key-custody-and-unlock.md) | **Accepted.** No plaintext secret from the release binary; unlock policies with FIDO2 and Vault/KMS factors; rotation | decisions 1 and 2 are built; slots, policies, the cold sub-key, rotation and node delivery are built; amendments accepted 2026-11-18 |
| [0012](./0012-server-backup-and-deployment.md) | **Accepted 2026-11-18 with the owner-question recommendations.** Server that cannot decrypt, object store, signed history, backup to S3 or a filesystem | stages 1 to 4 built; of stage 5, what ADR 0016 left of it is modelled and built (signed checkpoints beside a workspace in a bucket), awaiting the review |
| [0013](./0013-tailnet-relay-and-mailbox.md) | **Superseded by ADR 0016.** Tailnet relay and mailbox for sealed envelopes: a relay that stores sealed bytes by recipient, reachable over the tailnet only, with an access list of signed identity documents | stage 4 of ADR 0012 decision 13; built, then removed with ADR 0016 |
| [0014](./0014-wallet-key-identity-for-the-relay.md) | **Superseded by ADR 0016** (the wallet-signed device binding is kept as peer proof). The wallet key is the relay identity: a one-line CIP-8 binding (hardware-signable) links a payment or stake key to a device; the typed fingerprint check at enrolment stays; open admission with abuse bounds; durable registry; logout in the TUI session. Amends ADR 0013 | amends ADR 0013 decisions 2, 3, 6 and 7; the binding is built and kept, the rest removed |
| [0015](./0015-stateless-relay.md) | **Superseded by ADR 0016** (the S3 client and the lease are kept). Stateless relay pods: queues, bindings and tombstones in an S3-compatible object store with conditional writes behind the existing ports, one writer per relay identity by a lease in the store, a pinned DERP region; several pods as one active pod and a warm standby per identity, with two or more identities per operator | amends where ADR 0013 and ADR 0014 store their state; the relay parts were removed |
| [0016](./0016-one-binary-peer-mail.md) | **Accepted 2026-12-22.** One binary, peer-to-peer mail, no relay service: a peer's mail waits in the sender's outbox, any peer may stay reachable in service mode, state sits behind store adapters | supersedes ADR 0013, 0014 and 0015; amends ADR 0006 and ADR 0012; the relay is removed; the peer link and the mail are built (not confirmed between machines) |
| [0017](./0017-holder-peers.md) | **Accepted 2026-12-22**, off by default. Holder peers: a member of the group keeps sealed mail for another who is away, when all three operators allowed it | the deferred part of ADR 0016 decision 3 |
| [0019](./0019-cardano-primitives-from-blink-labs.md) | **Accepted 2026-12-22.** Cardano primitives come from Blink Labs' modules, behind the ports; what stays ours is held to them by differential tests | leaf primitives migrated, the transaction builder is the remaining phase (issue #80); extends ADR 0007 |
