# Owner decisions

One list of the choices the work left to the owner. The owner delegated them to the coordinating session on 2026-12-22; this page is its decision log. A decision here does not change code by itself: the third column of the first table says whether the tree does it.

Three parts: [decided](#decided), [only a real device or service can settle](#only-a-real-device-or-service-can-settle) (these are not decisions), and [still open](#still-open).

## Decided

Decided 2026-12-22 by the coordinating session, under the owner's delegation.

| Decision | Reason | State in the tree | Where it lives |
| --- | --- | --- | --- |
| Holder peers ([ADR 0017](../explanation/adr/0017-holder-peers.md)) are **accepted**, off by default | The only way mail moves between two devices that are never online together without a server; nothing is held until three operators agree | built | ADR 0017; security review, round three |
| `spo party hold allow --for-all` is **wanted** (one command allows a holder for every peer both sides know) | Three commands for each pair is too much for a group; the operator still runs it and is told what it discloses | built (SPO-Xmail-IF-064) | ADR 0017 section 12 |
| Envelopes a holder keeps are **padded by default** | A holder should not tell a signing request from a message by its length | built (SPO-Xmail-SEC-021) | ADR 0017 section 12; PM15 |
| Hold grants are **not carried over** a rotation | A new identity is trusted by hand; a grant names a fingerprint | built (this is what it does) | ADR 0017 section 9 |
| A **share for each recipient** of the 32 envelopes a sender may have at a holder (U2) | One peer that stays away must not fill the room of all the others | built (SPO-Xmail-INV-026) | PM17; security review, U2 |
| A repeat that a holder brings is **logged against the holder** (U5) | An honest signer's refusal counter must not be raised by somebody else | built (SPO-Xmail-INV-027) | PM18; security review, U5 |
| A device's **node key can be replaced** (T13) | A stolen one would outlive a new identity | built: `spo party rotate --tailcat` | T4, T13; security review, V7 |
| The backup sink keeps accepting **only short-lived keys or a web identity** | A long-lived key on an operator's disk is what the sink's Object Lock is there to survive | built | [spo CLI](../reference/spo-cli.md), `store backup`; [Xbackup](../../spec/extensions/Xbackup.md) |
| `stake import-key` keeps **requiring a terminal** for the four groups of the stake address; no flag | A flag would let a script copy the groups from the message that carried the file, which is the attack | built | SPO-Xparty-SEC-202; journey findings |
| The TUI lock default stays `locked_session = "stop"` | A locked screen with a session still running acts for an operator who has left | built | [spo.toml](../reference/spo-toml.md), `[tui]` |
| The **tailcat test retry** for a second endpoint on one node key stays | It concerns a test only: the library sometimes loses the first handshake; the product uses a key for each peer | built | `adapters/tailcat/stream`, `TestTwoDialersWithOneNodeKey`; T11 |
| **No Vault or KMS factor for cold keys** (issue #24) | A cold key would need a networked service at each use, and whoever runs it could withhold the key; a backend stays one of two factors that open an online workspace | built: the unused derivation is removed | ADR 0011, amendments; SPO-Xunlock-SEC-015 |
| **Platform and synced passkeys stay out** (issue #19) | They need a module or a page in the browser; the standard-library-first rule wins | built: a passkey that says it can be synced is refused, a second security key can be added | ADR 0011, amendments; SPO-Xunlock-PRE-052 |
| **No automatic second witness** for the head of a workspace in a bucket, for now (issue #21) | A signed checkpoint, the record on each computer and `store verify --head` cover what is known; a witness is a second service to run | a documented limit: a bucket that puts back the state together with its checkpoint is seen only by a computer that knows a later head | [ADR 0012](../explanation/adr/0012-server-backup-and-deployment.md), notes of stage 5; S-ST2 |
| gouroboros and bursa follow their releases since issue #80 (2026-12-22, checked against a real node on a local network); `rsc.io/qr` stays, and the `tailscale.com` and `gvisor` pins stay, **until a release needs a change** | A gouroboros upgrade can change query decoding, so each one repeats the check against a node; the pins follow tailcat | built | [dependency review](./dependency-review.md) |

## Only a real device or service can settle

No decision helps with these. Each needs somebody with the thing.

| What | What to do | Concern or place |
| --- | --- | --- |
| The Go toolchain of the flake (`nixpkgs-go`) is pinned to **a commit of nixpkgs `staging-next`**, by its hash, and not to `nixos-unstable`. Go 1.27.5 fixes six advisories in the standard library that `govulncheck` reports as reachable from `spo` (GO-2026-7037, -7038, -7039, -7049, -7051, -7052), and on 2026-12-22 `staging-next` and `staging` were the only nixpkgs branches with it (`nixos-unstable`, `nixpkgs-unstable`, `nixos-unstable-small`, `master` and `release-26.11` had Go 1.27.4). The binary cache has that Go, `govulncheck` and the standard environment for the three systems, so nothing is built from source. Only `spo` is built with this input | Put `nixpkgs-go.url` back to `github:nixos/nixpkgs?ref=nixos-unstable` once that has Go 1.27.5, then `nix flake update nixpkgs-go` and the Nix workflow | the first Nix run of pull request 82 |
| **A second signing key of IOG's binary cache is trusted** (`cache.iog.io:WRJe6Seo/cztEAe2f1vTQw26eX+7A37tnps9jdUsgJA=`), beside the old `hydra.iohk.io` key, in `flake.nix`, the CI workflow and `scripts/determinate-nix-config.sh`. The cache no longer serves signatures by the old key, so with it alone Nix ignored the cache and built GHC and cardano-node from source (the `devshell` jobs ran over half an hour on three runners at once). Whoever holds this key signs the cardano-node and cardano-cli binaries a development shell runs. The key was taken from the `flake.nix` of `IntersectMBO/cardano-node` and of `IntersectMBO/cardano-cli`, on their main branches, read over HTTPS from GitHub on 2026-12-22; the revisions this flake pins still name only the old key. | Confirm the key against a source you trust more (IOG's own announcement), or remove it and accept builds from source. Drop the old key once no pinned input needs it. | the first run of the `devshell` jobs on pull request 82 |
| Ledger and Keystone signing and wallet proofs | The [device checklist](./hardware-device-checklist.md) | E23, WP2 |
| A real FIDO2 authenticator (unlock, recovery, cold keys, checkpoint key, layout) | The check list in the [handoff](./handoff.md#real-device-checks-fido2-tpm-systemd) | E23, S7, S9, S19 |
| A bucket at AWS, R2 or GCS (backup sink, workspace at a location) | One command with your credentials: [real-service tests](./real-service-tests.md#s3-workspace-in-a-bucket-lease-backup-sink) (issues #13 and #17) | S6, S22, S-ST1, S-ST5 |
| AWS KMS as an unlock factor (Vault and OpenBao are tested) | One command with your own credentials: [Tests against real services](./real-service-tests.md#aws-kms-unlock-factor-emulators-only) | E25 |
| A live Demeter endpoint over Ogmios, and whether it offers a WebSocket | [ogmios-unconfirmed](./ogmios-unconfirmed.md) (issue #42) | N1, #55 |
| A node socket of a real `cardano-node`, confirmation depth included | [Node socket checklist](./node-socket-checklist.md) | N6 |
| Two and three real machines: peer link, mail, holder, co-owner registration | Rows 35 to 46 of the handoff | PM1, PM14 |
| A Mac | Run the binary; it only cross-builds and vets | issue #53 |
| The systemd unit, and `spo node-keys` on a TPM host | [Run as a service](../how-to/run-as-a-service.md) | PM5, E23 |

## Still open

| Question | Options | Recommendation | Where |
| --- | --- | --- | --- |
| Confirmation depth over Ogmios | done: (b), a WebSocket client that follows the chain while it waits, run against a real Ogmios 7.0.0 on a private network | nothing to decide; whether a hosted endpoint takes a WebSocket is asked before anything is built | [ADR 0006](../explanation/adr/0006-chain-access-providers.md); issue #55 |
| Sealed layout, implementation notes marked "proposed amendment, awaiting owner" (format and exporter: local directory only, order of writes, when the head is signed) | confirm as built, or change before stage 5 | confirm as built | [ADR 0012](../explanation/adr/0012-server-backup-and-deployment.md), "Implementation notes, stage 3" |
| Questions ADR 0011 lists as needing the owner (a `strict` workspace with no recovery slot, the second factor of recovery under `hardware`, Vault or KMS without FIDO2 under `hardware`, a third policy above `standard`, the CTAP2 library) | as listed there | each recommendation there is what is built; the record was accepted without a separate answer to each | [ADR 0011](../explanation/adr/0011-key-custody-and-unlock.md) |
| Cold-key sub-keys: one wrap per daily authenticator, or one only (as built)? | keep; add a wrap per slot | keep until somebody has two authenticators in use | handoff, cold-role sub-keys |
| Upstream reports for tailcat are drafted and not sent | send; keep | send (it is an outward action, so the owner sends) | [drafts](./upstream-tailcat-reports.md); issue #31 |
| `govulncheck` runs on pushes only, and CI actions are pinned by tag | schedule it and pin by commit; leave | do both | [dependency review](./dependency-review.md) |
| One binary means the start-up code of every library `spo` links (824 packages; the separate key-writer had 338) runs in the process that later decrypts the block producer's KES and VRF keys (ONE-1, SPO-Xcustody-SEC-623) | (a) accept, as one binary was required; (b) embed the key-writer and start it from memory, which keeps one file and closes the gap | (a) for now, (b) before a release that operators run on a block producer; the ADR records the risk as accepted by the requirement, not by a decision on this risk | [ADR 0011](../explanation/adr/0011-key-custody-and-unlock.md), amendment; issue #78 |
| Governance documents that link Intersect's JSON-LD contexts read "not verified", because that repository states no licence and the contexts are not built in (CIP-2). Three anchor documents from the same repository are in the test data | (a) leave both; (b) ask Intersect for a licence statement, then build the contexts in; (c) remove the three test documents | (b), an outward step, so the owner asks; until then (a) | register CIP-2; issue #77 |
| A pool registered with an IPv4 relay by an earlier `spo`, or by the Bash workbench with cardano-cli 11.2.3.0, announces the address reversed | check each such pool's relay on chain and register again where it is reversed | do it; this is an action on the owner's pools, not a choice | issue #81; register BLK1 |
| `flake.nix` pins cardano-cli 11.2.3.0, whose release writes an IPv4 relay reversed. A commit that moves the pin to 11.9.0.0 exists (`claude/w-nix`, 7b99d43) and is **not merged**: its release binary writes the address right and the scripts' version gate (SPO-Cconf-INV-008) admits it, but the parity tests and the real-script end-to-end test did not run with it, it is days old, and it is built on the Dijkstra ledger, ahead of node 11.1.3 | (a) merge the pin after a parity and end-to-end run on a machine that reaches cache.iog.io; (b) pin the cardano-cli of the cardano-node 11.1.3 release instead; (c) leave it and do not register IPv4 relays with the Bash workbench | (a); until then (c) | issue #81; register BLK1; `nix build --accept-flake-config -L .#checks.x86_64-linux.spo-parity` |
