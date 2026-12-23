# Architecture of `spo`

`spo` is one binary built as a hexagon (ports and adapters) around six bounded contexts. This page names the contexts, what each owns, the ports between them, and how a test holds the shape. The reasons are in [ADR 0002](./adr/0002-architecture-and-dependencies.md) and [ADR 0016](./adr/0016-one-binary-peer-mail.md); how the rest of the repository is assembled is in [Architecture](./architecture.md).

The module builds one program. On a block producer the same file runs as `spo node-keys`, the start-up helper, which is the only code that writes a plain KES or VRF key. It is a composition root of its own beside the command tree: `main` runs it before anything else when it is the first argument, it imports nothing that opens a workspace, and the command tree cannot import it ([ADR 0011](./adr/0011-key-custody-and-unlock.md#amendment-one-binary)).

## The layers

```text
              driving adapters                          driven adapters
        adapters/cli     adapters/tui        sqlitestore  native  koios  ogmios
                 \           /               tailcat  peerlink  envelope  objstate ...
                  v         v                              |
              +------------------ app/ (use cases) --------|---------+
              |                        |                   |         |
              |                        v                   v         |
              |   domain/ (rules, no I/O)  <------  ports/ (interfaces)
              +------------------------------------------------------+
                  cmd/spo builds the adapters and hands them to the use cases
                  platform/ : sealing, guarded memory, processes, terminals
```

Imports point inward: `domain` imports only `domain`; `ports` imports `domain` and `platform`, and each package of it belongs to one context, so a use case is compiled against the ports it names and no others; `app` imports `domain`, `ports` and `app`, never an adapter and never `os`; adapters never import a use case; the command tree and the TUI call use cases. Only `cmd/spo` sees everything.

## The contexts

| Context | Aggregates (root first) | Domain and use cases | Main ports | Adapters |
| --- | --- | --- | --- | --- |
| **Custody**: who may use which key, and how the store unlocks | Workspace (unlock slots and policy), Key (reference, role, history) | `domain/custody`, `domain/unlock`, `domain/identity`, `domain/layout`, `domain/checkpoint`, `domain/wsstate`; `app/keyring`, `app/registry`, `app/workspace`, `app/workstate`, `app/backupsink`, `app/checkpointkey`, `app/layoutexport`, `app/layoutread`, `app/nodekeys` | `Store` and `Vault` (in `ports`, for every context), `custodyport`, `keyport` (`Signer`), `signatureport`, `factorport`, `wrapport`; for the state `stateport`, `leaseport`, `objectport`, `layoutport`, `scratchport`; `importport` | `sqlitestore`, `fido2cli`, `vaultkms`, `objstore`, `objstate`, `objlease`, `layoutdir`, `upstreamdir` (read only), `exportdir` |
| **Pool operations**: what an operator wants to do on chain | Pool, the signing session (the witnesses of one transaction, for a registration and for any other), StakeAccount, Wallet, GovernanceAction, the transaction plan | `domain/pool`, `domain/signing`, `domain/stake`, `domain/governance`, `domain/txbuild`, `domain/assets`, `domain/poll`, `domain/catalyst`; `app/poolops`, `app/signings`, `app/stake`, `app/wallet`, `app/governance`, `app/assets`, `app/txflow`, `app/txsettle` | `signingport`, `txport` (`TxBodyBuilder`, `TxAssembler`, `FeeEstimator`, `TxQueue`), `poolport`, `governanceport`, `assetport`, `catalystport`, `transferport`, `nodeport`; the key generators are in `keyport` | `native` (ledger and keys), `hwcli`, `gpg`, `qrcode` |
| **Chain access**: an anti-corruption layer with no aggregate | none; values are three-valued readings (a value, none, unknown) | `domain/chain`; `app/query`, `app/txconfirm`, `app/airgap` | `chainport`, which every context may use: `ProtocolParametersReader`, `UtxoReader`, `TipReader`, `PoolStateReader`, `TxSubmitter`, `TxStatusReader` | `koios`, `ogmios` (Demeter is a preset of it), `native/n2c` (the node socket), `offline`, `transferfile`, `genesisfile` |
| **Collaboration**: who the peers are, what each may ask, where each request stands | PartyRegistry (Party, Scope), the signing request (request, response; the witnesses go into the signing session of Pool operations), Rotation, wallet proof | `domain/party`, `domain/walletproof`, `domain/peerproof`, `domain/nativescript`; `app/parties`, `app/multisig` (coordinator and signer), `app/freshproof`, `app/idrotation`, `app/proofsign`, `app/ownproof`, `app/handles` | `partyport` (`PartyRegistry`, `EnvelopeSealer`/`EnvelopeOpener`, `ApprovalGate`, `ReplayLog`), `envelopeport`, `proofport` (`ProofSigner`), `HandleDirectory` | `partystore`, `envelope`, `filebag`, `adahandle` |
| **Mail**: getting a sealed envelope to a peer; knows nothing of what it means | Outbox (OutItem), Inbox entry, HoldBook (HoldGrant) and HeldItem | `domain/mail`; `app/mail`, `app/holding`, `app/session` | `mailport`, `envelopeport` (`EnvelopeSender`, `EnvelopeReceiver`, `EnvelopeAcker`), `peerport` | `mailstore` (the outbox as a record of the workspace store) |
| **Peer link**: one live connection to a peer | Session | `domain/peerlink`; `app/peerlink` | `peerport`, `streamport` | `peerlink` (the protocol) over `grpcwire` (gRPC and its generated code), `tailcat/peertunnel` and `tailcat/stream` (the only code that sees the tunnel library) |

Contexts talk through ports. The path of a message:

```text
 Collaboration                Mail                        Peer link                  peer's device
 app/multisig  --sealed-->  outbox  --app/session-->  ports/peerport  --stream-->  tailcat (DERP or direct)
      ^                        ^                                                        |
      |                        +------ acknowledgement: accepted or refused <-----------+
      +----------------------- the handler of the message type <---- received envelope --+

 When two devices are never online together, a third that all three operators allowed
 (a holder, ADR 0017) keeps the sealed envelope: A --HoldCarry--> B --HoldHandover--> C
```

The envelope is sealed and signed end to end ([ADR 0005](./adr/0005-party-envelope-and-signing-policy.md)). The link and a holder see ciphertext. A request for a pool cold key is never sent over a link: it travels as a file.

## State

The workspace is one sealed store. It is a directory on this computer, or the same sealed file in the operator's bucket, guarded by a lease and conditional writes ([ADR 0016](./adr/0016-one-binary-peer-mail.md) decision 6). Only `cmd/spo` knows which: no string in `domain`, `ports` or `app` names a kind of location.

## How `internal/archtest` holds it

The rules are tests on the import graph and the source, so a change that breaks one fails `go test`. They run for the release build and, with `-tags plainlayout`, for the test build.

| Rule | Test |
| --- | --- |
| The layers above | `TestLayering`, `TestUseCasesDoNotImportOS` |
| Every package is of one context, and the ports that all contexts share take from the domain the shared kernel only | `TestBoundedContexts`, `TestTheSharedPortsTakeTheKernelOnly` |
| A library has one home: `os/exec` in `platform/execx`, SQLite in `sqlitestore`, Blink Labs in `native`, guarded memory in `platform/secret`, the TUI library in `tui` | `TestConfinedImports` |
| Cardano encodings written by hand are a counted list that only shrinks ([ADR 0019](./adr/0019-cardano-primitives-from-blink-labs.md)) | `TestCardanoEncodingsAreNotWrittenByHand` |
| Only the tunnel adapter reaches tailcat, tailscale.com, gVisor and WireGuard | `TestTunnelLibrariesHaveTwoImporters`, `TestTunnelAdapterDirectImportsAreAllowListed` |
| Only the wire speaks gRPC, and its generated code is the contract's | `TestOnlyTheWireSpeaksGRPC`, `TestTheProgramLinksNoOtherServiceOfGRPC`, `TestTheGeneratedCodeIsCurrent` |
| What carries envelopes cannot open them | `TestTransportPackagesReachNothingThatCouldOpenAnEnvelope` |
| Mail and the peer link import a listed set of packages; held mail passes one place | `TestMailImports`, `TestPeerLinkImports`, `TestHeldMailGoesThroughOnePlace` |
| The TUI reaches the workspace by commands only | `TestTUIIsDrivenThroughTheCommandTreeOnly`, `TestTheTUIReachesTheWorkspaceByCommandsOnly` |
| The command tree cannot write a secret in clear | `TestReleaseBinaryHasNoPlainStore`, `TestUpstreamReaderNeverWrites`, `TestOnlyTheStartUpHelperImportsThePlaintextWriter` |
| Only the composition root knows where the state is | `TestOnlyTheWiringKnowsWhereTheStateIs`, `TestNoInnerLayerNamesALocation` |
| One program | `TestTheModuleHasExactlyOneCommand` |
| The start-up helper runs first, alone, and cannot open a workspace | `TestMainGivesTheProcessToTheHelperFirst`, `TestStartUpHelperCannotOpenAWorkspace` |
| End-to-end test packages cannot dial a live host | `TestEveryEndToEndTestPackageIsGuardedAgainstTheNetwork` |

## The three ways to run it

| Mode | Command | What runs |
| --- | --- | --- |
| One command | `spo <command>` | Opens the workspace, does one thing, closes it |
| A session | `spo tui`, or `spo session` | The workspace stays open; the peer link is up; mail moves and is approved by the operator |
| Service | `spo serve` | As a session, but it asks nothing and signs nothing: it receives and delivers |

Chain access is chosen separately: online (a node socket), light (Koios, or Ogmios) or offline (a transfer file); see [the reference](../reference/spo-cli.md).
