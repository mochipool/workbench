# Architecture audit

A developer's audit of `spo/` against its own rules: the bounded contexts of [ADR 0016](../explanation/adr/0016-one-binary-peer-mail.md), the dependency rule of [ADR 0002](../explanation/adr/README.md), one stateless binary, and no point that every operator depends on. Taken on 2026-12-22 at the commit "merge: the co-owner registration flow onto the branch". Several areas were being edited at the time, so evidence is given by file and symbol; line counts are of non-test code.

It was made by reading the code and by the import graph. Nothing here was found by running the program, and where a consequence is inferred and not reproduced the text says so.

## Verdict

The hexagon holds: no inner layer imports an adapter, a library type or I/O, and only `cmd/spo` puts adapters together. The model inside it was uneven. Custody's policy, the workspace state and the peer session were real aggregates with their rules in the domain. Three central ones were not: the outbox, the signing session and the party registry were records whose rules were spread over a use-case package, an adapter and the CLI. All three have a root since. The findings are as they were taken; the map, the leaks, the aggregates and the debt below follow the code.

| # | Finding | Section |
| --- | --- | --- |
| F1 | `app/multisig` (7,407 lines) is four contexts' work in one package. The root of Mail, `OutItem`, is one of its JSON records, changed field by field from five files. *Done: steps 1 and 6.* | [1](#1-bounded-contexts), [2](#2-aggregates-and-invariants) |
| F2 | The party registry has no root. Its rules exist in the domain and again, weaker, in `adapters/partystore`; a change of scope skips the domain's checks. | [2](#2-aggregates-and-invariants) |
| F3 | The CLI (31,019 lines) runs 18 store transactions of its own, among them authority (scope) and key creation. | [2](#rules-that-live-in-the-cli) |
| F4 | Two hosts cannot be replaced by the operator: `uptime.live` (light mode with Koios) and `ipfs.io`. A third, tailcat's DERP map, is a default all peers share. | [3](#no-central-point-the-hosts) |
| F5 | The signing session is stored inside a pool descriptor, so Pool operations and Collaboration depend on each other, and a transaction that has no pool is kept in an empty fake descriptor. **Done** (issue 68): `domain/signing`. | [1](#1-bounded-contexts) |

## 1. Bounded contexts

### The map

ADR 0016 names six contexts. Three more words are needed to give every package a place: *workspace state* (its decision 6, not in its table), *workspace import* (from the [context map](../../spec/domain/context-map.md)) and the shared kernel. `contextOf` in `spo/internal/archtest/context_test.go` is the authority; a package missing from it fails the build.

| Context | Domain | Use cases | Ports and adapters |
| --- | --- | --- | --- |
| Custody | `custody`, `unlock` | `custody`, `hwkeys`, `keyring` | `ports/custodyport`, `keyport`, `signatureport`, `factorport`, `wrapport`; `sqlitestore`, `initfiles`, `vaultkms`, `fido2cli`, `gpg`, `storeaudit` |
| Pool operations | `pool`, `stake`, `sharedwallet`, `governance`, `assets`, `catalyst`, `poll`, `tokenmeta`, `transfer`, `txbuild`, `txparam` | `poolops`, `poolkey`, `nodekeys`, `opcounter`, `stake`, `wallet`, `assets`, `registry`, `governance`, `catalyst`, `poll`, `query`, `airgap`, `txflow`, `txconfirm`, `txsettle`, `owners` | `ports/signingport`, `txport`, `poolport`, `governanceport`, `assetport`, `catalystport`, `transferport`, `nodeport`; `transferfile`, `qrcode`, `nodeage`, `nodefiles`, `native/hotkeys`, `cmd/spo/nodekeys` |
| Chain access | `handle` | `handles`, `providerkey` | `ports/providerport`; `koios`, `ogmios`, `native/n2c`, `offline`, `genesisfile`, `adahandle`, `httpfetch`, `tokenregistry` |
| Collaboration | `party`, `walletproof`, `proofkey`, `peerproof` | `multisig`, `parties`, `freshproof`, `idrotation`, `proofsign`, `ownproof` | `ports/partyport`, `envelopeport`, `proofport`; `partystore`, `envelope` |
| Mail | `mail` | `mail`, `holding`, `session` | `ports/mailport`, `mailstore`, `filebag` |
| Peer link | `peerlink`, `relay` | `peerlink`, `relayadmin` | `ports/peerport`, `ports/streamport`, `ports/relayport`, `peerlink`, `relayfile`, `tailcat` and its four parts |
| Workspace state | `wsstate`, `layout`, `checkpoint` | `workstate`, `backupsink`, `checkpointkey`, `layoutexport`, `layoutread` | `ports/stateport`, `leaseport`, `layoutport`, `objectport`, `scratchport`; `objstate`, `objlease`, `objstore/*`, `location`, `layoutdir`, `scratchdir` |
| Workspace import | | `workspace` | `ports/importport`; `upstreamdir`, `exportdir` |
| Shared kernel | `chain`, `identity`, `cose`, `nativescript`, `keyfile`, `sshsig` | | `ports`, `ports/chainport`, `ports/labels`, `ports/partylog` (shared by all) |
| Serve every context | | | `cli`, `tui`, `cmd/spo`, `native`, `hwcli`, `config`, `systemclock` (also the random ids), `toolchain`, `platform/*` |

Judgements on the open questions:

* **Workspace state is a context of its own.** It has its own aggregate (`wsstate.State` with its claim), its own ports and words (place, claim, turn, retire), and imports nothing of the others. ADR 0016's table should gain the row. Backup and the sealed layout are its second part: they too are about where the workspace is, not about keys.
* **Session is not a context.** `app/session` is a process manager: it joins presence (Peer link) to the queue (Mail) and owns no record. It belongs to Mail.
* **Wallet proof is a sub-domain of Collaboration.** `walletproof`, `proofkey`, `peerproof`, `proofsign` and `ownproof` form a clean cluster with one consumer. It needs a name in the model, not a move.
* **Party, link and proof meet in one struct.** `party.Party` holds the identity, the scope, the link card (`Link`) and the proof (`Proof`). That is right for display and wrong as a write model: each has its own evidence and its own time of change. Keep one record, but change each part through its own method of the root (step 2).

### Where contexts leak

| Leak | Evidence | Judgement |
| --- | --- | --- |
| Mail's aggregate is in Collaboration | `multisig.OutItem`, `Outbox`, `Pump` (`app/multisig/state.go`, `outbox.go`); record kinds `multisig.outbox`, `multisig.events` | *Closed.* The aggregate is `mail.Outbox`, its repository `mailport.Outboxes`, its use cases `app/mail.Outbox`; the names of the record kinds stay, since they are stored. It was the largest divergence. ADR 0016 noted the outbox stayed for the sake of one transaction; that reason does not hold, since every record is written through the same `ports.NamedWriter` whichever package has the rule. |
| Mail knows what envelopes mean | `mail.OutItem.Collection`, `Slot`, `TTL`, `ColdKey`, `DeclineReason`, `UncheckedAt`, `Rotation`, `Notice`; `mail.MaxTTL`, `CanCarry` and `Housekeeping` switch on `party.Type` | Contradicts the ADR's "knows nothing about what an envelope means". `CanCarry` is a security list and may stay as a policy; the rest should be facts Collaboration hands over when it queues. *Closed*: an item now has one `Subject` that only `domain/signing` makes and reads, and three flags given when it is queued (`NeverOverNetwork`, `SealedByOldIdentity`, `AnswerSettles`); the stored record has a version and the old list is read and rewritten (step 1). |
| Mail's loop uses Collaboration's types | `app/session` takes `multisig.Outbox`, `OutItem`, `Handled`, `HoldJob`, `ErrNotDue` | *Closed* (debt D2): all are Mail's own. |
| Pool operations and Collaboration depend on each other | `domain/pool/witness.go` (`Collection`, `Slot`, `Fill`, `Assign`, `Reassign`) imports `domain/party`; `app/multisig` imports `domain/pool` | Debt D1. A collection is about a transaction, not a pool: `multisig.newStandalone` parsed the text `{}` as a descriptor to have somewhere to keep one. **Done**: the session is `domain/signing`, stored through `ports/signingport`, and the decoded transaction that both contexts show is `domain/txview`. |
| Peer link calls the registry's use cases | `app/peerlink` imports `app/parties` | *Closed* (debt D3): it was only the event log and one error. |
| The audit log is one context's and all use it | `parties.Event`, `AppendEvent`, `peerKinds`; `multisig.Events` | The kinds are strings written in `multisig`, `parties`, `peerlink` and the CLI. *Closed*: the kinds, the shares and the bounds are `party.EventLog`'s, the record `ports/partylog`'s. A kind is still a string where it is written; `TestEveryKindOfEventIsClassified` finds each. |
| `domain/party` is a published language grown large | 2,931 lines: identity, registry, every message body (`Note`, `HoldTerms`, `LinkCard`, `ProofChallenge`) and the decoded view of a transaction (`TxView`, `Flow`) | Imported by 35 packages. Splitting the transaction review (`txview`, `flow`, `scope parts`) from the identity is worth it; the message bodies are the language and may stay together. |

### God packages and thin ones

* `app/multisig`: coordinator (1,271 lines), signer (1,720), holding (856), mail (647), fresh proofs (638), identity rotation (619), outbox (514), records (420). Since step 6 the coordinator, the signer, the records and the desk are left; `Node` hands the rest on to `app/holding`, `app/freshproof` and `app/idrotation`. `Coordinator` and `Signer` embed one `Node`, so each reaches everything.
* `adapters/cli`: imports 31 of 32 use-case packages and 21 of 29 domain packages. Size alone is not the fault of a driving adapter; the rules in it are (F3).
* `adapters/sqlitestore` (13,321): slots, rekey, cold records, restore, migration. The unlock policy itself is `unlock.Check` in the domain, called from here, which is right. `restore_counters.go` compares pool counters, which is a rule of Pool operations.
* `app/mail` was a thin table gateway and is now the outbox's use cases as well; the inbox's one rule is in it and not in `domain/mail`.
* Custody has no use-case package for its largest acts (init, unlock, slots, rekey, rotate, restore). `cli.SealedOps`, `SlotAdmin` and `RecoveryAdmin` are application ports that the CLI owns. *Now `app/custody` over `ports/custodyport` (step 7): it makes a workspace, changes its slots, and chooses the credential. Restore is still a command over the store's own operation.*

### One concept, several words

| Concept | Words in use | Keep |
| --- | --- | --- |
| Another operator's device | party (code, commands), peer (help, mail, link), device (binding) | *Party* for the enrolled record, *peer* for a party seen over the link |
| A party that keeps mail for another | holder (commands, ADR 0017), `Keeper` (code) | *Holder*. The code avoids it because `TestNoUseCaseNamesAHolder` reserves the name for key holders; reserve `KeyHolder` instead |
| Several signatures on one body | witness collection, collection, request, signing session (ADR) | *Signing session* for the aggregate, *request* for the message to one signer |
| Evidence of a wallet | binding, wallet proof, proof, offer; stored kind `relay.own` | *Binding* for the dated statement, *fresh proof* for the answered challenge |
| Session | `spo session`, `peerlink.Session`, `workstate` session lease, the CLI's open store | *Session* for the first only; *connection*, *session lease*, *open workspace* |
| Slot | unlock slot, slot of a collection, slot of the chain | Qualify in every exported name |
| Inbox | the inbox (`mail.inbox`), the signer's requests (`multisig.signer`), the directory `party/inbox` | *Inbox*, *requests*, *drop folder* |
| A fingerprint as text | `Fingerprint.String()` (groups), `hexFP` (plain) | One stored form; `parties.Event` normalises two today |

`ports.ErrRefusedByTransport` and `ErrIdentityRefused` are words of the removed relay: no transport of the module returns them.

## 2. Aggregates and invariants

*Where* says who enforces the rule: **D** the domain, **U** a use case, **A** an adapter, **C** the CLI.

| Context | Aggregate (root, identity) | Main invariants | Where | Transaction |
| --- | --- | --- | --- | --- |
| Custody | Workspace unlock table (`unlock.Table`, workspace id) | At least one way in; policy never weakened unseen | D (`unlock.Check`, `Weakens`), called by A | One SQL transaction; good |
| Custody | Key (`custody.KeyRef`: role and identity) | A plan names one signer for each demand; a cold key is opened in one use | D (`custody.Plan`) and A (cold records) | Good |
| Pool operations | Pool (`pool.Descriptor`, name) | Fields valid together; no change while signatures are collected | D for validity; **C** for the second and for every edit | Load, edit, store in a command |
| Pool operations | Transaction plan (`txbuild`) | What was confirmed is what is signed; change returns every asset | D and U | None; a value |
| Pool operations | Pending update (`assets.Pending`, transaction id) | A record changes when its transaction is confirmed, once | D and U (`txsettle`) | Pending and target in one; good |
| Collaboration | Party registry (`party.Registry`) | Fingerprint, name and node key are unique; one successor for a rotated identity | D | One; whole list, good |
| Collaboration | Signing session (`signing.Session`, and `signing.AskedSession` for what was asked of whom) | One witness for a slot, verified; body final; answer belongs to its request | D | Two records in one transaction; good |
| Collaboration | Signer's request (`signing.Request` in a `signing.Inbox`, message id) | Approved from *pending* only; never signs twice | D: typed states (`signing.RequestState`), changed only by its methods | Good |
| Mail | Outbox (`mail.Outbox` of `mail.OutItem`, message id) | Delivered only by the word of the recipient's device, once; nothing lost silently; retry wait; an item queued with `NeverOverNetwork` (what is for a cold key) never over a network or through a holder; only the current identity seals, but for `SealedByOldIdentity`; what an item is about is a `Subject` it does not read | D | Whole list in one record, which has a version |
| Mail | Inbox (`mail.Entry`, message id) | Once for each id; bounded for each party | U (`app/mail.Add`) | With the replay entry; good |
| Mail | Hold book (`mail.HoldBook`) | Three consents; quotas | D; the model to copy | Good |
| Peer link | Session (`peerlink.Session`, pair) | One connection for each pair; who dials | D | In memory |
| Workspace state | State (`wsstate.State`, workspace id) | A writer claims before it reads; a generation never goes back | D | One conditional write; good |

### Invariants that the domain does not hold

1. **The registry's uniqueness is written twice, and the copies differ.** `party.Enroll` refuses a node key that any active party *listens or dials* with (`holdsNodeKey`). `partystore.Put` and `Rotate` compare the listening key only. `Enroll` runs first, so enrolment is safe; the adapter's copy is a second, weaker rule that a reader may take for the real one.
2. **A changed scope is not validated.** `Enroll` calls `Scope.normalised` (sorted, no duplicates, known roles, bech32 pools). `partystore.Registry.SetScope` stores what it is given. The only checks are in `partyScopeCommand`, whose `canonicalPools` copies `parties.canonicalPool`. Nothing refuses a scope on a revoked party or on one that is no coordinator.
3. **The state of an outbox item is about fifteen independent fields.** *Closed for writing: only `mail.Outbox` sets them, by its transitions, and what it gives away is a copy. The stored form still has the fields.* `Sent`, `Delivered`, `Expired`, `Refused`, `AckedAt`, `WithdrawnAt`, `DeclinedAt` and others are set in `outbox.go`, `mail.go`, `assign.go`, `hold.go` and `rotation.go`; `OutItem.State` works out afterwards what they mean. Combinations that mean nothing can be stored.
4. **A signer's request is a string state machine** changed in `signer.go`, `coordinator.go` and `rotation.go`.
5. **The inbox's bound** (the oldest read note makes room, an unread one never) is in `app/mail.Add`.
6. **The replay log's quota and pruning** are in `partystore.Replay.Record`: a security rule (SPO-Xparty-INV-022) in an adapter. *Closed: `party.AcceptedIDs` has both, and `partystore` reads and writes the record.*

### Rules that live in the CLI

| Symbol (`adapters/cli`) | Rule or act | Belongs in |
| --- | --- | --- |
| `partyScopeCommand`, `scopeWidens` | The whole "change scope" use case, with its event; what counts as widening authority | `app/parties`, `party.Scope` |
| `partyRun.nodeKey`, `ownLinkAddress`, the start of `party serve` (`party_net.go`) | Creating the node key, the shared key and the link address. The shared key is created in two places: one looks again inside its transaction, the other writes what it decided on an earlier read | `app/peerlink` |
| `operatorFields`, `withField`, `validateWhole`, the `descriptor set` command | Editing a pool, and "no change while a witness collection is open" | `pool.Descriptor` with a method `Edit` |
| `authorityCategories`, `foldedError` | Which parts of a transaction are authority and must be seen before approval | `domain/party` beside `TxView` |
| `storeKeyDirectory` | Which keys this signer owns | `app/multisig` or `keyring` |
| `peerView.standing` | When a binding proves nothing | `domain/peerproof`, which has the words for fresh proofs |
| The decline note (`party_review.go`) | A second transaction after the refusal; its error is dropped, so the note can be lost unsaid | An argument of `Signer.Refuse` |
| `store_purge.go`, `checkpoint.go`, `rename.go`, `provider.go`, `setMetaFields` | Small use cases written in the command | *Done:* `app/peerlink` (`PurgeRetired`), `app/checkpointkey` (`StoreRecords`), `app/owners`, `app/providerkey`, `app/registry` |

The second write of the shared key is a check outside its transaction. On one computer the workspace's exclusive lock hides it. With a remote store written in turns (SPO-Xstate-INV-010), another computer could store a key between the read and the write, and this one would replace it, which would cut off the peers that hold the first. That is inferred, not reproduced.

### Transactions across aggregates

Handling an envelope writes the replay entry, the effect, the outbox and the event in one `Store.Update`. It crosses aggregates on purpose (SPO-Xmail-INV-005) and is safe because the workspace has one writer. Keep it: the use case owns the transaction, and each aggregate owns its rules. The cost is that `multisig.outbox` is one record rewritten with every envelope in it.

## 3. The hexagon

* **Ports.** `peerport`, `stateport`, `leaseport` and `streamport` are the pattern to follow: narrow, named for a need, leaves. `internal/ports` is the opposite: 4,584 lines, importing 14 domain packages, so each use case is compiled against every context (D5). `ports/labels` (3,169 lines) holds behaviour, a resolver from names to identities; it is an application service and not a port. *Divided (step 9): `internal/ports` is about 900 lines (records and kinds, secrets, the clock, the tools) and takes `domain/identity` alone; 19 packages beside it are of one context each.*
* **Domain.** No I/O, clock or randomness. Third-party code is `golang.org/x/crypto` only, for hashes and one cipher, and no library type is in a signature. *`tokenmeta.Build` took a `context.Context` for its signing callback; the callback now holds it itself, and no package of the domain imports `context`.*
* **Use cases and time.** There are three idioms: `ports.Clock`, a `Now func()` field, and `time.Now` called directly (47 uses in seven packages; D8). Leases do need the monotonic clock of the process, which a port can give as well. *Now one: `ports.Clock` is the date that goes on a record, `ports.Timers` the process's own clock for how long something lasts and for every wait, `ports.IDSource` the random ids. A clock is required, and none is assumed when it is missing. What stays outside is the deadline of a `context`, which the runtime measures on the same monotonic clock, and the `Sleep` function of `txconfirm`.*
* **Composition root.** Adapters are constructed in `cmd/spo` only. The use cases are assembled in the CLI, from ports in `cli.Env` and functions in `cli.Deps`. ADR 0002 lets the driving adapter call use cases, and this is acceptable; the price is that `cli.Env` is a service locator of about 100 fields with `Has`, `Reason` and `Absent`.
* **`cmd/spo` holds behaviour.** `location.go` (848 lines: `headMemory`, `workDir`, `localPlace`, `bucketPlace`) is an adapter. `fresh.go` and `online.go` (`gatedNode`, `syncGate`) are decorators that carry the freshness rule of ADR 0006, and belong in an adapter package with tests of their own. *Moved: `adapters/chainguard` and `adapters/location`. What is left of `location.go` (about 600 lines) chooses between a directory and a bucket, and joins the use cases of `app/workstate` to the CLI's ports and to the sealed store: it calls use cases and implements interfaces of the CLI, which a driven adapter may not, so it is composition.*

### A stateless binary: what is kept outside the store

| What | Where | Why | Judgement |
| --- | --- | --- | --- |
| `spo.toml` | Workspace directory | Trust anchor: names servers and the unlock backend, so it is never read from a remote place (SPO-Xstate-SEC-003) | Right. It is the one file to carry to a new computer |
| `workspace.spo`, its head file and lock | Workspace directory | The store itself in local mode; the head detects a rollback | Right |
| Head record of a remote store (`headMemory`) | Workspace directory | Only memory of the newest state seen; without it an old copy cannot be told from the current one | Needed. A new computer starts without it and says so (SPO-Xstate-SEC-002) |
| Sealed working copy | `$TMPDIR/spo-state-*` | SQLite needs a file | Sealed, locked and swept by the next run. A crash leaves ciphertext |
| `workspace.spo.link.lock` | Workspace directory | One tunnel for each node key on this computer | Right. With a remote store, two computers are kept apart by the session lease |
| Marker of an unfinished `init` | Workspace directory | Lets a second run clean up | Right. Its port is `custodyport.NewWorkspaceFiles`, and `custody.Create` decides what it allows |
| `party/inbox`, `party/outbox` | Workspace directory or `[party]` | Envelopes carried by hand | Exchange, not state |
| `offlineTransfer.json` | Path given | The air-gap bundle, with a queue of signed transactions | State the operator carries, in upstream's format. Not covered by the remote store |
| Pin file of a layout directory (`.layout-*.pin`) | Workspace directory | Detects a replaced layout | Right |
| Scratch: `spo-hw-*`, `spo-gpg-*`, `spo-snapshot-*`, `spo-layout-*` | `$TMPDIR` | Inputs of external tools | Removed at the end of the command, but not after a crash: of these only `spo-layout-open-*` is swept by a later run |
| `relay.json` | The directory of `spo relay` ([Xrelay](../../spec/extensions/Xrelay.md)) | A private relay's address, certificate key and members | Right. It is no workspace: a relay starts with nobody there |
| Leases (writer, session) and sealed copies | The operator's bucket | One writer, one session | Remote state in the operator's own place |
| `SPO_STORE`, `SPO_DEVICE`, the toolchain manifest, AWS and Vault variables, `TERM` | Environment | Configuration | Read, never written |

Nothing is cached between runs: handle lookups and the sync gate live for one process. There is no state in a home directory. The claim "stateless" is true with a remote store in the sense of SPO-Xstate-INV-005; with the default local store the state is the workspace directory.

The module ships one program (SPO-Xpeerlink-INV-001). The helper that runs on the block producer was a second one until issue #78; it is `spo node-keys` now, a package that imports no store and no wallet and that `main` runs before anything else ([ADR 0011](../explanation/adr/0011-key-custody-and-unlock.md#amendment-one-binary)).

### No central point: the hosts

Every host the binary can contact, as found by the audit. Step 8 has since given each a setting; the kept list is [Hosts](../reference/hosts.md). "Chosen" means that the operator typed or confirmed it. `TestEveryBuiltInHostIsKnown` holds the compiled-in ones.

| Host | For | Mode and moment | Chosen by the operator? | Replace with |
| --- | --- | --- | --- | --- |
| `api.koios.rest`, `preprod.`, `preview.` | Chain reads and submission | Light with Koios; online only when named in `spo provider order` | Default, shown and confirmed at `init` or `provider set` | `[koios] url`, or Ogmios |
| **`uptime.live`** | Protocol parameters, constitution, last enacted action | Light, whenever Koios is configured, also beside Ogmios | **No.** The confirmation at `init` is about Koios; the documents name this host, no setting does | **Nothing.** Only a workspace with Ogmios alone avoids it |
| `api.handle.me`, `preprod.`, `preview.` | ADA Handles (sub-handles; the answer is checked on chain) | Light, or online with a web provider; when a handle is typed or `party show --handles` is asked | Default | `[handles] url`; cannot be turned off |
| `tokens.cardano.org` | Token registry | Light, mainnet, `asset meta check` | Default | `[registry] url`; test networks have none |
| **`ipfs.io`** | An `ipfs://` anchor document | Light and online, when a governance command reads one; announced first | **No** | **Nothing.** `AnchorSource.IPFSGateway` exists and nothing sets it; the default is a literal in `domain/governance.FetchURL` |
| Hosts named on chain | Anchor documents, pool metadata | Light and online; announced first (`announce.go`) | No, by nature; https only, size-bounded | Not fetching |
| **`tailcat.dev`** (DERP map) and the relays it lists | Finding a relay for the peer link; the relays pass ciphertext when no direct path exists | The map: when a device chooses its link address (the first `party card export`, `session` or `serve`, and `--new-address`), and at each start of the older `party serve`; `party connect` only for an address that names no relay. The address then holds the relay, and later sessions fetch no map. The relay: in every session | Default; said before the request since D7 (not at the time of the audit) | `[tailcat] relay` (then no map and no public relay), or `derp_map_url` |
| A relay in a peer's link card | Reaching that peer | When dialling | By the peer; checked against the operator's map (SPO-Xpeerlink-SEC-206) | The peer's choice |
| Ogmios, by Demeter or self-hosted | Chain reads and submission | Light; online when named | Yes, no default | `[ogmios] url` |
| Cardano node | Everything on chain | Online | Yes | `spo provider set node` |
| Object store, and AWS STS | Remote store, backup sink | When a location or sink is given | Yes | Endpoint variables |
| Vault; AWS KMS and STS | Unlock factor | At unlock | Yes | `[vault]`, `[kms]` |

Offline mode contacts none of the web hosts. The peer link has no server of the project, and no operator depends on another. What is left of a shared point is the DERP map: by default every operator's link starts with one third party's file. A group can run its own relay with this binary ([how-to](../how-to/run-a-private-relay.md)), and then uses neither; the guide to working with a peer links to it.

## 4. Dependencies between packages

Counts of import edges between layers, from `go list -json ./...` (133 packages; `test/` and `archtest` left out):

| From, to | packages | ui | app | ports | domain | adapters | platform |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `cmd` | 2 | 2 | 7 | 4 | 10 | 37 | 8 |
| ui (`cli`, `tui`) | 2 | - | 31 | 4 | 21 | - | 10 |
| `app` | 32 | - | 37 | 36 | 135 | - | - |
| `ports` | 10 | - | - | 9 | 28 | - | 5 |
| `domain` | 29 | - | - | - | 45 | - | - |
| `adapters` | 41 | - | - | 44 | 59 | 12 | 37 |
| `platform` | 17 | - | - | - | - | - | 2 |

There is no upward import. The packages most depended on are `domain/chain` (47), `domain/party` (35), `domain/custody` (34) and `domain/identity` (26); the second is the only one that is not kernel.

Sideways:

* **Use case to use case, 37 edges.** Most go to three helpers that are really application services: `keyring`, `hwkeys`, `txflow`. `session` to `multisig` and `peerlink` to `parties` cross contexts.
* **Adapter to adapter, 12 edges**, all within one technology (`objstate` to `objlease` to `s3client`, the parts of `tailcat`, `nodefiles` to `nodeage`). Now an exact list.
* **`peertunnel` imports `adapters/peerlink`** for the interfaces it implements (`Tunnel`, `Listener`, `Dialer`). They belong in `ports/peerport`.

Splits made to avoid a cycle:

* `domain/proofkey` exists because `custody` may not import `walletproof` and the reverse; it is a good split with a poor name.
* `leaseport.Clock` repeats `ports.Clock` so that the lease does not import the package with the secret buffers. The cause is that `ports` holds the secret buffers with the clock; that is so after step 9 too.
* `app/peerlink` is given functions by the CLI (`LinkConfig`, `LinkOps`) since it may not see the tunnel.
* `cli.LinkOps`, `PartyKit.SetScope` and `SetProof` are functions beside the `ports.PartyWriter` they should be methods of.

## 5. Rules now enforced

Added to `spo/internal/archtest`; each has a check that it bites, and all pass with and without `-tags plainlayout`.

| Test | Rule |
| --- | --- |
| `TestBoundedContexts` | Every package is of one context; imports between contexts of the inner layers go in the listed directions. Mail and Peer link may import of Collaboration only what it publishes: `domain/party`, `ports/partyport` and `ports/envelopeport` |
| `TestTheSharedPortsTakeTheKernelOnly` | `internal/ports` and `ports/chainport` take from the domain the shared kernel only |
| `TestOnlyTheCompositionRootWiresAdapters` | Only `cmd/` imports driven adapters, but for the 12 edges listed |
| `TestTheInnerLayersArePure` | Third-party imports of domain, ports and use cases are an exact list, and so no library type is in their signatures; no I/O, network, log or random package |
| `TestHeldMailGoesThroughOnePlace` | The names that move an envelope through a holder, that make an outbox of items (`mail.RestoreOutbox`) and that name its record are used in the listed files only |
| `TestTheMailDoesNotNameWhatAnEnvelopeIsAbout` | No field of `domain/mail`, in Go or in the stored form, names a collection, a slot, a cold key or a rotation, and nothing there fills or reads such a field of an audit entry |
| `TestUseCasesAskThePortForTheTime` | Direct uses of the clock, counted for each package |
| `TestTheCLIOpensNoNewTransaction` | Calls of `Store.Update` in a command, counted for each file |
| `TestTheDrivingAdaptersHoldNoTechnology` | No HTTP client, database, ledger or envelope encoding, or cryptography in the CLI and the TUI |
| `TestEveryBuiltInHostIsKnown` | A host named as a whole URL in the code is in the list. It does not see hosts put together from parts (AWS) or named by a library (tailcat) |
| `TestNoCommandRemovesAWorkspaceItself` | A command names no file that `init` makes, and removes or renames files of its own only, counted for each file |
| `TestOnlyCustodyChoosesBetweenPassphraseAndFactors` | A command that uses factors has asked `custody.Choice` or its open session; none looks at a slot kind or a policy to choose |
| `TestNoFieldOfTheCommandsIsAnOperationWithACredential` | No field of `cli.Deps` is a function that takes or gives a credential |
| `TestTheProviderSettingsAreWrittenThroughTheirPort` | Writes of the whole `spo.toml` by a command, counted for each file; the provider commands have none |
| `TestConfinedImports` (repaired) | The terminal UI library moved to `charm.land`, and the old rule no longer matched it |

A counted list fails when it grows and only logs when it shrinks, so that a worker who pays a debt is not blocked by another's merge. Lower the number in the same change.

### Debt

| Id | What | Counted | Removed by |
| --- | --- | --- | --- |
| D1 | Pool operations imports `domain/party` | 3 edges, now none | done: the decoded transaction is `domain/txview`, in the shared kernel; its decoder is the port `ports/reviewport` |
| D2 | `app/session` imports `app/multisig` | 1 edge, now none | done |
| D3 | `app/peerlink` imports `app/parties` | 1 edge, now none | done |
| D4 | Store transactions in commands | 18, in 11 files; 11, in 7, after steps 2, 4 and 5; now none | done |
| D5 | Domain packages in the shared `ports` | 14, now 1, of the shared kernel | done |
| D6 | Registry and replay rules in `partystore` | none: `party.Registry` (no caller applies a rotation outside it) and `party.AcceptedIDs` | done |
| D7 | Hosts with no setting | 2, now none | done |
| D8 | Direct clock uses, one random source, one `context` in the domain | 47, 1, 1, now none | done |
| D9 | `app/multisig` hashes with `blake2b` itself | gone | step 3 |

## 6. Refactoring plan

In order. Each step is for one worker and leaves stored records and envelopes byte for byte as they are; none needs a migration, with one exception: the outbox record of step 1 has a version since its items lost their signing fields, and the form before is read and rewritten at the next save. **Every step starts by adding a test that reads a record written by the current code**, because most of these types are their own JSON. Names of record kinds (`multisig.outbox`, `relay.own`) stay, since they are stored; only Go names change. The three most valuable are marked ★.

**1. ★ The outbox becomes Mail's aggregate.** *Done. `OutItem` kept its name, and `testdata/outbox.json` in `app/multisig` is a record of the code before. The second point is the one change of this plan to a stored form: `adapters/mailstore` reads the old list and writes an object with a version at the next save, and an older `spo` refuses that object.* Packages: `domain/mail`, `app/mail`, `app/multisig`, `app/session`, `adapters/cli` (type names).
   1. Add `mail.Outgoing` to the domain with the transitions `Queue`, `Handed`, `Acknowledged`, `Failed`, `Expire`, `Withdraw`, `Decline`, `HeldBy`, `Rearm`, and `Outbox` as the collection with `Due`, `Sweep` and the bounds. Move the bodies of `OutItem.State`, `Mail`, `waiting`, `reset` and `tidy` into it.
   2. Collection, slot, cold-key and rotation facts become one opaque `Subject` and three flags given when queued (`NeverOverNetwork`, `SealedByOldIdentity`, `AnswerSettles`). `domain/signing` makes and reads the subject; the audit log keeps its collection and slot through a function that `multisig` gives to the outbox.
   3. Move the record and the `Outbox` and `Pump` use cases to `app/mail`; `multisig` queues through it with the same writer, so the transaction is unchanged. `app/session` then drops `multisig`.
   * Risk: high, since it touches delivery. Do it in those three commits.
   * Proof: `app/multisig` and `app/session` suites unchanged but for names; `mail_e2e_test.go`; a table test of every (state, transition) pair; the record round-trip test. D2 goes.

**2. ★ A root for the party registry.** *Done. The replay log is `party.AcceptedIDs`, beside the registry and not in it: it is a record of its own that changes with every envelope. `testdata/replay-before-domain.txt` in `partystore` is a record of the code before.* Packages: `domain/party`, `adapters/partystore`, `app/parties`, `ports` (`PartyWriter`), `adapters/cli/party.go`.
   * `party.Registry` with `Enroll`, `Revoke`, `Rotate`, `ChangeScope`, `RecordProof`, `RecordLink`; every method checks the whole set, with `holdsNodeKey`. `ChangeScope` normalises, refuses an empty scope and a revoked party, and returns whether authority widened. `partystore` keeps `load` and `store`. Move the replay quota to the domain likewise.
   * `parties.ChangeScope` runs the transaction and the event; the command parses, asks and prints. Delete `canonicalPools` and `scopeWidens`.
   * Risk: medium. A stored scope that the stricter rule would refuse must still load: check on change, not on read.
   * Proof: `partystore` tests move to the domain as they are; new tests for scope on a revoked party, duplicate roles, and a node key that another party dials with; `party_e2e_test.go`.

**3. ★ The signing session leaves the pool descriptor.** Packages: new `domain/signing`, `domain/pool/witness.go`, `app/multisig`, `app/poolops`, `app/txflow`.
   * Move `Collection`, `Slot` and `Fill` to `domain/signing`, with the coordinator's `collState` and `slotState` and the signer's request states as methods in place of strings. `domain/pool` keeps only the reading and writing of `regWitness` as raw JSON, handed a value by the use case. `newStandalone` goes: a session without a pool is a session.
   * Risk: medium to high; `regWitness` must stay readable by upstream's scripts.
   * Proof: the witness tests of `domain/pool` moved unchanged; golden files of `regWitness`; `registration_e2e_test.go`, `witness_e2e_test.go`; `test/parity`. D1 and D9 go.
   * **Done** (issue 68, SPO-Xparty-INV-840 to 845): `domain/signing` holds the session with all its rules, among them that the slots are the credentials the body names; `ports/signingport` and `app/signings` store it, a registration in `regWitness` and any other as a record of its own; `app/poolops` and `app/multisig` use that one implementation, and a stored session is written only over the version that was read. Golden files made by the older code hold the stored form. `newStandalone`, D1 and D9 are gone.
   * Then the records of the requests: `signing.Asked`, `AskedSession` and `SlotRequest` are what the coordinator asked of whom, `signing.Inbox` and `Request` what a signer holds, with typed states and a method for each change (`Ask`, `TakeBack`, `Accept`, `Refused`, `Void`; `Claim`, `Release`, `Approve`, `Decline`, `Reopen`). A method refuses a change that the state does not allow, also when a use case forgot to ask. `app/multisig` reads and writes the two records, whose bytes did not change (`testdata/record-*.json`, written by the code before the move). The aliases in `domain/pool/collection.go` are gone.
   * **Remaining**: nothing.

**4. Key and address creation out of the CLI.** *Done for the keys; the command still stores the chosen address.* Packages: `app/peerlink`, `adapters/cli` (`party.go`, `party_link.go`, `party_net.go`), `ports`.
   * One use case, `EnsureLinkKeys`, that looks and writes inside one transaction, behind a port that makes keys. Risk: low.
   * Proof: a test where the key appears between the read and the write; `party_link_e2e_test.go`.

**5. Editing a pool in the domain.** *Done.* Packages: `domain/pool`, `app/poolops`, `adapters/cli/pooldescriptor.go`.
   * `pool.NewDescriptor` and `Descriptor.Edit(field, value)`, which refuses while a session is open; use cases for `new` and `set`. Risk: low; the order of fields in the file must not change.
   * Proof: `pool_e2e_test.go`; a golden descriptor before and after an edit.

**6. Split what is left of `app/multisig`.** *Done, before step 3 (which moves only the coordinator's and the signer's records). `Node` keeps its methods and hands them on. The rotations that wait are still in the signer's record, which `app/idrotation` reaches through its interface `Signings`.* Packages: `app/multisig`, new `app/holding`, `app/freshproof`, `app/idrotation`.
   * Pure moves, one package in each commit, `Node` cut down to what each needs. The typed audit vocabulary moves to `domain/party`; `app/peerlink` then needs no `app/parties`. `TestHeldMailGoesThroughOnePlace` and `mailImports` name files and must be changed in the same commit.
   * Risk: medium, by size only. Proof: tests move with their code; no assertion changes. D3 goes.

**7. Custody and housekeeping use cases.** *Done.* Packages: `app/custody`, `ports/custodyport`, `adapters/cli` (`init.go`, `unlock.go`, `store*.go`, `provider.go`, `checkpoint.go`, `rename.go`, `assetmeta.go`, `party_review.go`).
   * Move `SealedOps`, `SlotAdmin` and `RecoveryAdmin` to a port of the application, then one use case at a time. The review rules (`authorityCategories`) go to `domain/party`. Risk: medium: secrets change hands, so each move keeps who destroys the buffer.
   * Proof: `unlock_e2e_test.go`, `cold_e2e_test.go`, `restore_*_e2e_test.go`; the counter of D4 falls with each.
   * *Done.* Each command now calls a use case that looks and writes in one transaction. Where an answer of the operator or a signature comes between the look and the write, the write compares again:

     | Command | Use case, context | What the old code allowed when another writer came between |
     | --- | --- | --- |
     | `workspace checkpoint-key enroll`, `remove` | `checkpointkey.StoreRecords.Replace`, Workspace state | A first enrolment, which proves nothing, replaced a key that had appeared; a replacement or removal hit another key than the one it was authorised for (SPO-Xbackup-INV-800) |
     | `store purge-retired` | `peerlink.ListRetired`, `PurgeRetired`, Peer link | The audit entry stayed when the deletion failed, and named records that this command had not deleted (SPO-Xparty-INV-801) |
     | `asset meta generate` | `registry.GenerateTokenMetadata` with `Set`, Pool operations | A settled mint, or another entry with the same sequence number, was written over (SPO-Xconfirm-INV-803) |
     | `provider token set`, `clear` | `providerkey.Set`, `Clear`, `Find`, Chain access | No race. `clear` said "removed" when nothing was stored (SPO-Xcustody-OUT-802) |
     | `<kind> rename`, `merge` | `owners.Rename`, `FindIn`, `Merge`, Pool operations | None: the checks were in the transaction already |

     The workspace has one writer at a time (a lock, or the lease of a remote store), so these were second lines of defence and not faults seen in use; the tests put the second writer there.
   * *Done.* The rules that were left in the command layer:

     | Rule | Now in |
     | --- | --- |
     | `SealedOps`, `SealedStore` and the optional ports of a store (`SlotAdmin`, `RecoveryAdmin` and the others) | `ports/custodyport`, Custody. `adapters/cli/custody.go` keeps the names as aliases for the composition root |
     | Which rotation or slot removal is refused, and which authenticator does what | `custody.Rotation.Plan`, `Removal.Plan`, `CheckBackendFactor`, `CheckRecoverable` (SPO-Xunlock-PRE-806, OUT-024) |
     | The order in which credentials are presented, and who destroys them | `custody.ChangePassphrase`, `NewRecoveryKey`, `Recover`, `Rotate`, `RemoveSlot`, `AddAuthenticator`, `AddBackend` (SPO-Xunlock-INV-805). `TestTheCLIChangesSlotsThroughCustody` keeps commands from asking a store for these ports |
     | Which parts of a body a review must show whole | `party.AuthorityParts`; a test fails when a field of the body view is judged by nobody |
     | The reason given with a decline | `parties.NoteDecline` |
     | The order of the checks of `store verify --checkpoint`; "this state is signed already" | `backupsink.VerifyPair`, `SignState` |
     | Which endpoint a provider may have | `providerkey.CheckEndpoint` (SPO-Xcustody-PRE-804); the form of a node address is `platform/endpoint.CheckNode` |

   * *Done.* What was carried from there. The golden tests of `cmd/spo` (`init-files.golden`, `provider-settings.golden`) were taken from the code before and did not change with the move; `init-files.golden` then gained one line in each case that removes an unfinished workspace, the second look described below:

     | Was | Now |
     | --- | --- |
     | `ExportMaterial`, a function in `cli.Deps` | The port `layoutport.WorkspaceTaker` and the use case `layoutexport.Take`, Workspace state |
     | `init` settled an unknown outcome and removed files itself | `custody.Create` over `custodyport.NewWorkspaceFiles`, Custody, since the slots, the policy and the id decide; `adapters/initfiles` has the paths (SPO-Xunlock-PRE-035) |
     | `store verify`, `store restore`, the ordinary open, `store convert` and the layout commands chose the credential by three rules in three places | `custody.Choice`, with a method for each rule: a file that is read, a backup that is restored, a layout |
     | `provider set` and `provider order` edited `spo.toml` | `providerkey.Name`, `NameNode` and `SetOrder` over `providerport.Settings`, Chain access; `adapters/config` writes the file (SPO-Xunlock-PRE-051) |

   * *Decided.* `printReviewSections` attributes a folded line to its part by rendering the view with that part alone, so it belongs to the renderer and stays there.
   * *Found by this step and closed with it*: `init` looked at the unfinished workspace before it asked whether to remove it, and not again after the answer, so when another `init` finished that workspace while the question waited, the answer `y` removed a finished workspace. `custody.Create` now reads the file again after the answer and removes only what is still the unfinished one (`TestWhatChangedWhileTheQuestionWaitedIsKept`). A change between that second look and the removal is still possible; it is a matter of microseconds and no longer of the minutes an operator takes to answer.

**8. Every host is the operator's.** *Done.* Packages: `adapters/config`, `cmd/spo`, `domain/governance`, `docs/reference`.
   * Settings `[koios] parameters_url` (with the value `provider` to read them from the provider itself) and `[ipfs] gateway`; the literal leaves the domain; `off` for `[handles]`; the DERP map's host is said when the link starts, as `announce.go` does for others. Risk: low.
   * Proof: config tests; a test that a light workspace with every setting given contacts only those hosts (`test/netguard`).

**9. Divide `internal/ports` by context.** *Done in one step, by a program that moved each declaration and named it anew in every user, so nothing was left behind as an alias.*
   * *What the one package had hidden came to light and was settled: a pool registration asks for the fingerprint of a name, not for the registry; whether a signer is a device is asked in `txport` (`IsHardware`), beside the capability; the text envelope (`keyfile.Envelope`), the key hash (`chain.KeyHash`) and the rule of what nobody signs raw (`cose.LooksLikeSignedStatementInput`) are of the shared kernel.*
   * *The start-up helper no longer links `internal/ports`: of the ports it has `nodeport` alone. A store client may link no port but `leaseport` and `streamport`.*
   * *`ports/labels` stays where it is: the sealed store and the signers, which are driven adapters, resolve names with it, and an adapter may not import a use case.*
   * Packages: `ports`, then all by import path.
   * One context in each commit, `ports/partyport` and `ports/mailport` first, with aliases left behind until the last. `ports/labels` becomes an application service. Risk: low, but it conflicts with everyone; do it in a quiet week.
   * Proof: the compiler; lower `sharedPortsImport` each time.

**10. One idiom for time and randomness; adapters out of `cmd/spo`.** *Done. `ports.Clock` did not grow: the timers are a port beside it, `ports.Timers`, so that the use cases that only date a record, and their forty fakes, do not carry them. `app/session` and `app/workstate` have tests on a clock moved by hand (`porttest.ManualTimers`): the renewal of the lease, the rest of a busy writer, the age of a state, a peer's share. The suites of `adapters/objstate` and `objlease` against the bucket protocol still run in real time with short times, so they are not faster.* Packages: `app/workstate`, `app/session`, five small ones; `cmd/spo/location.go`, `fresh.go`, `online.go`.
   * `ports.Clock` gains timers; a port gives random ids. `location.go` becomes `adapters/location`, and the gates `adapters/chainguard`. Risk: medium in `workstate`, where the lease must stay on the monotonic clock.
   * Proof: the turns and lease suites with a fake clock, which should also make them faster.

Do not start 3 while other work is open in `app/multisig`.
