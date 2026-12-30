# Dependency and security review (spo)

Date: 2026-12-22. Scope: the Go module in `spo/`. Rule applied ([ADR 0016](../explanation/adr/0016-one-binary-peer-mail.md), decision 8): the standard library first; a module only for what is hard or risky to write.

**Refreshed later the same day** for the tree as it is now: the relay is removed, the AWS SDK is no longer linked (the backup sink uses `adapters/objstore/s3client`), tailcat is v0.8.0 and the darwin build works. Versions, counts and sizes below are of that tree.

**How this was judged.** `go list -m -u -retracted -json all` for versions, dates, deprecations and retractions; `go list -deps` and the module cache for what is linked and why. **`govulncheck` was not run** (vuln.go.dev is not reachable from the review environment), so this review makes no claim about known vulnerabilities. No module is called "archived": nothing in the module metadata says so for a direct dependency, and repository pages were not consulted. "Latest" is what the module proxy reported on the date above.

## Direct modules

| Module | Purpose here | Used in (non-test) | In use (date) | Latest (date) | Verdict | Reason |
| --- | --- | --- | --- | --- | --- | --- |
| `filippo.io/age` | envelope and node-key encryption | `adapters/envelope`, `adapters/nodeage` | v1.4.0 (2026-12-01) | same | keep; upgraded from v1.3.2 | a reviewed encryption format |
| `github.com/awnumar/memguard` | locked, wiped memory for secrets | `platform/secret` | v0.23.0 (2025-08-27) | same | keep | guard pages and canaries are easy to get wrong |
| `github.com/fxamacker/cbor/v2` | CBOR for envelopes, sealed records, FIDO2 data | `platform/seal`, `adapters/{envelope,fido2cli,sqlitestore}` | v2.10.0 (2026-10-28) | same | keep | a parser of untrusted input with configurable limits; the standard library has no CBOR |
| `github.com/blinklabs-io/gouroboros` | Cardano ledger types and node-to-client protocols | `adapters/native`, `native/n2c`, `native/hotkeys` | v0.227.3 (2026-12-22) | same | keep; upgraded from v0.219.0 | see [gouroboros and bursa](#gouroboros-and-bursa) and [ADR 0019](../explanation/adr/0019-cardano-primitives-from-blink-labs.md) |
| `github.com/blinklabs-io/bursa` | Cardano key derivation and key files | `adapters/native` | v0.32.0 (2026-12-21) | same | keep; upgraded from v0.26.0 | follows gouroboros |
| `github.com/blinklabs-io/go-bip39` | mnemonics | `adapters/native/software_keys.go` | v0.2.1 (2026-10-20) | same | keep | key derivation must match other wallets exactly |
| `github.com/tailscale/tailcat` | peer-to-peer tunnel | `adapters/tailcat`, `tailcat/stream`, `tailcat/admit` | v0.8.0 (2026-11-23) | same | keep; upgraded from v0.7.0 | see [tailcat v0.8.0](#tailcat-v080) |
| `tailscale.com` | what tailcat is built on (keys, DERP, netstack); its DERP and STUN server for `spo relay serve` (no new module, 1.0 MiB of the binary) | `adapters/tailcat`, `tailcat/stream`, `tailcat/admit`, `tailcat/relay`, one type in `cmd/spo` | v1.105.0-pre (2026-11-18) | v1.106.7 (2026-12-16) | keep; follows tailcat | version is dictated by tailcat; a pre-release pseudo-version |
| `gvisor.dev/gvisor` | TCP abort on streams | `adapters/tailcat/stream/stream.go` | 2026-11-17 | 2026-12-22 | keep; follows tailcat | part of the tunnel's netstack |
| `go4.org/mem` | read-only byte view that tailscale's key constructors take | `adapters/tailcat/keys.go`, `stream/keys.go` | 2024-05-01 | same | keep | `tailscale.com` links it anyway. Avoiding it means passing a private key through a hex encoding |
| `google.golang.org/grpc` | every link between two `spo` processes ([ADR 0018](../explanation/adr/0018-grpc-between-spo-processes.md)) | `adapters/{grpcwire,peerlink,tailcat}`, `tailcat/relay` | v1.86.0 (2026-12-11) | same | keep; new | deadlines, flow control and HTTP/2 are easy to get wrong. Pulls in `genproto/googleapis/rpc` (generated messages; 2026-10-26) |
| `google.golang.org/protobuf` | the messages of those links | `adapters/grpcwire`, `tailcat/relay` | v1.36.12 (2026-08-10) | same | keep; was indirect | the ledger libraries link it anyway |
| `golang.org/x/crypto` | Argon2id, XChaCha20-Poly1305, BLAKE2b | `platform/seal`, `domain/*`, `app/multisig`, `adapters/native` | v0.62.0 (2026-12-15) | same | keep; upgraded from v0.59.0 | none of the three is in the standard library |
| `golang.org/x/sys` | `openat`, locks, `mlock`, terminal ioctls, process hardening | `platform/{secret,secretfd,tty}`, `adapters/{layoutdir,filebag,config,cli,tui}` and others | v0.51.0 (2026-12-02) | same | keep; upgraded from v0.50.0 | `syscall` is frozen and incomplete |
| `modernc.org/sqlite` | the sealed store | `adapters/sqlitestore` | v1.64.0 (2026-12-01) | same | keep; upgraded from v1.62.0 | an embedded database, without cgo |
| `github.com/spf13/cobra`, `pflag` | command tree; the TUI is generated from it | `cmd/spo`, `adapters/{cli,tui}`, `platform/uihint` | v1.10.2 (2025-12-03), v1.1.0 (2026-10-29) | same | keep; pflag upgraded from v1.0.10 | standard `flag` has no command tree |
| `charm.land/bubbletea/v2`, `lipgloss/v2` | terminal UI | `adapters/tui`; lipgloss also in `adapters/tui/{theme,ui}` | v2.4.1 (2026-12-16), v2.1.1 (2026-11-15) | same | keep; bubbletea upgraded from v2.1.1 | terminal handling |
| `github.com/charmbracelet/x/ansi` | text width and truncation | `adapters/tui` | v0.12.0 (2026-11-26) | v0.12.1 (2026-12-15) | keep (replaces go-runewidth) | the renderer already measures with it |
| `charm.land/bubbles/v2` | `key` (the bindings of every screen, drawn as its help) and `spinner`; nothing else of it | `adapters/tui` | v2.2.1 (2026-08-24) | v2.2.2 (2026-11-20) | keep; new ([ADR 0020](../explanation/adr/0020-tui-presentation.md)) | v2.2.2 changes neither package and would raise go-runewidth to v0.0.31 and rivo/uniseg to an untagged commit; v2.2.1 raises nothing. The module requires `atotto/clipboard` for its text input, which is not imported: an archtest keeps it out of the binary |
| `github.com/charmbracelet/colorprofile` | the colours a terminal shows; the theme is built for that profile | `adapters/tui`, `adapters/tui/theme` | v0.4.3 (2026-03-09) | same | keep; was indirect | bubbletea already links it to reduce colours |
| `rsc.io/qr` | QR codes | `adapters/qrcode` | v0.2.0 (2018-06-05) | same | keep; watch | last release is from 2018. It is small, has no dependencies and only encodes our own data. Rewriting Reed-Solomon placement gains nothing |
| `github.com/makiuchi-d/gozxing` | reads the QR code of a link card in a photograph or a camera picture, and draws that of a card | `adapters/linkcard` | v0.1.1 (2021-10-05) | same | keep; new (2026-12-30); watch | the standard library reads no QR code, and finding one in a photograph is hard to write. Its input is a stranger's picture: it is bounded in size, a panic is caught, and what comes out is checked as a card file. Brings `golang.org/x/xerrors` |
| `github.com/mattn/go-runewidth` | text width | was `adapters/tui` | v0.0.30 | v0.0.33 (2026-12-11) | removed as a direct dependency | still linked through `x/ansi` |
| `github.com/btcsuite/btcd/btcutil` | bech32 encoding of age keys | was `adapters/envelope` | v1.2.0 (2026-05-14) | same | replaced by `internal/platform/bech32` | 80 lines, BIP-173 vectors. Still linked through bursa and gouroboros |
| `github.com/aws/aws-sdk-go-v2` (+ `config`, `credentials`, `service/s3`), `smithy-go` | S3 backup sink | was `adapters/objstore/s3` | n/a | n/a | removed as a direct dependency | `adapters/objstore/s3client` does the job with the standard library. Some AWS modules stay in `go.mod` as `// indirect`: `tailscale.com`'s test helpers import them; none is linked into `spo` |

## Notable indirect trees linked into `spo`

Package counts are from `go list -deps ./cmd/spo` under the release tags, linux/amd64.

| Tree | Pulled by (import chain) | Can it be cut? |
| --- | --- | --- |
| `tailscale.com` (163), `gvisor` (41), `tailscale/wireguard-go` (9) | tailcat | no; they are the tunnel |
| `gouroboros` (44) | `adapters/native` | no |
| `google.golang.org/protobuf` (27), `utxorpc/go-codegen` | `gouroboros/ledger/*` → `utxorpc/.../cardano` | no; every ledger era imports it |
| `consensys/gnark-crypto` (12) | `adapters/native` → bursa; also `gouroboros/ledger/leios` and `plutigo` | no, short of forking the ledger libraries |
| `plutigo` (7) | `gouroboros/ledger/*` | no |
| `coder/websocket` (4) | tailcat imports `tailscale.com/feature/derpwebsocket` | **no build tag cuts it** (new in tailcat v0.8.0) |
| `mdlayher/netlink`, `jsimonetti/rtnetlink` | `tailscale.com/net/netmon` | no; needed to follow network changes |
| `pkg/sftp`, `tailscale/gliderssh`, `u-root`, `creack/pty` | tailcat's SSH and SFTP server | **cut**: `ts_omit_ssh` |
| `tailscale/web-client-prebuilt` | `wgengine/netstack` → `ipn/ipnlocal` → `client/web` | **cut**: `ts_omit_webclient` |
| `godbus/dbus` | `tailscale.com/net/dns` | **cut**: `ts_omit_dbus` |

### Effect of the release tags

`spo/release-tags.txt` omits every optional `tailscale.com` feature except `netstack`, `gro`, `nattraversal` (with the `udptransport` it requires), `bakedroots` and `useproxy`. Measured on linux/amd64, Go 1.27.5, `CGO_ENABLED=0`, `-trimpath -ldflags "-s -w"`; module counts are the `dep` lines of `go version -m`.

| Build | Binary | Linked modules |
| --- | --- | --- |
| no tags | 61.5 MB | 85 |
| release tags | **56.3 MB** | **71** |

(Before the relay and the AWS SDK were removed the release build was 63.6 MB with 88 modules.)

The size gain of the tags is modest. The reason to use them is the code that is no longer there: an SSH server, an SFTP server, a web client, UPnP/NAT-PMP parsing of LAN traffic and log upload, in a process that holds keys.

Behaviour that changes: no port mapping, so a few more connections stay on the DERP relay instead of going direct. tailcat's own release binaries omit it too. `HTTPS_PROXY` support and NAT traversal are kept.

* `tools/spo.nix` builds with the tags.
* `internal/archtest` fails if the file drifts from tailscale's feature registry (a new feature, or a misspelt tag), or if the release links a cut tree.
* tailscale's test helpers do not compile under the tags, so the test suite runs untagged and `test/releasetags` runs the tunnel and the peer link once as shipped.
* A plain `go build` without `-tags` gives the larger binary.

## tailcat v0.8.0

Taken, with `tailscale.com` v1.105.0-pre. What changes for security:

* **Admission is a hook, and a nil hook admits everyone.** `AllowedClients` and `AddAllowedClient` are gone. Every `tailcat.Server` here sets `AllowClient` to an `adapters/tailcat/admit.List`, which always holds one key nobody holds; `internal/archtest` refuses a server made any other way, and tests run the engines with nobody allowed and after the last key is removed.
* **The hook is asked once.** A connected client is not asked again; `Server.DisconnectClient` drops one, but can miss a client that is being admitted at that moment ([upstream drafts](./upstream-tailcat-reports.md), U3). The coordinator server therefore still closes a revoked party's connections at its own listener, and the peer link's listener still rebuilds its server.
* **`Close` no longer hangs** with many connections (checked with 700). The stream caps and teardown bounds are kept.
* **DERP over a websocket.** When the DERP upgrade is refused (an HTTP proxy that intercepts TLS), the client retries inside a websocket. This links `coder/websocket`.
* NAT traversal is a feature of its own now; the release tags keep it.

It needs Go 1.27.4 or later. *2026-12-22:* the flake's `nixpkgs-go` is a commit of nixpkgs `staging-next` with Go 1.27.5, which fixes six standard-library advisories that `govulncheck` reports for `spo`; [owner-decisions.md](./owner-decisions.md) has the row and when to move it back.

## gouroboros and bursa

Taken on 2026-12-22: gouroboros v0.227.3 and bursa v0.32.0, with plutigo v0.13.3 (issue #80).

* `Connection.Close` takes a context; the node-to-client adapter was changed. An implicit acquisition now lasts one query, so the adapter acquires the state explicitly.
* The one-element wrapper around governance replies is read by the library. **Checked against cardano-node 11.1.3 on a local network**: v0.219.0 could not read the constitution, the committee or the last enacted actions there, v0.227.3 can.
* The release binary grew from 59.55 MB to 60.80 MB (linux/amd64); it links 75 modules, as before.
* Every recorded encoding stayed the same across the bump.

## Deprecated and retracted modules in the graph

None is linked into `spo`.

| Module | State |
| --- | --- |
| `github.com/pierrec/lz4/v4` v4.1.26 | the version in use is retracted (data loss in `ReadFrom` and `WriteTo`); reached only from test builds through `tailscale.com/tstest/integration` |
| `github.com/charmbracelet/{bubbletea,lipgloss,bubbles}` (v0 paths) | deprecated for the `charm.land` paths |
| `github.com/golang/protobuf`, `go.mongodb.org/mongo-driver`, `github.com/github/fakeca` | deprecated |
| `github.com/aws/aws-sdk-go-v2/feature/s3/manager`, two `GoogleCloudPlatform/opentelemetry-operations-go` modules | deprecated |

## Upgrades not taken

**tailscale.com and gvisor** follow what tailcat requires.

## Security posture

**Untrusted input.**

| Input | Parsed by | Bounds |
| --- | --- | --- |
| Envelopes from peers and files | age, then `fxamacker/cbor` | strict mode: no duplicate keys, indefinite lengths or tags; nesting, array and map limits |
| Hello of a tunnel connection | `adapters/grpcwire`, strict protobuf | 8 KiB, checked before allocation; two of a peer and 16 in all at once, 15 s |
| Calls and messages from an enrolled peer, or from an admitted key at a relay | gRPC's HTTP/2 framer and HPACK decoder (`golang.org/x/net`), then strict protobuf | only after the hello, or the proof; 1 MiB for a message, 8 KiB of headers, fixed windows, counted calls; connection, rate, idle and lifetime limits; no compression |
| Tunnel packets before admission | WireGuard, magicsock, tailcat's registration ping | tailcat's; the ping is read before any proof of the pre-shared key (upstream report U3) |
| Provider replies (JSON) | `encoding/json`, `platform/strictjson` | read through size limits |
| Node replies and transaction files (CBOR) | gouroboros | the library's own decoder; the largest parser we do not configure |
| FIDO2 tool output (CBOR) | `fxamacker/cbor` | nesting, array and map limits |

**Secrets.** Long-lived secrets sit in memguard buffers. Copies that cannot be wiped remain: the age identity (age takes only its bech32 string), the node and pre-shared keys inside tailcat and wireguard-go, and scalars inside `crypto/ecdh`. `runtime/secret` could reduce the last kind once it leaves `GOEXPERIMENT`.

**cgo** is off in the Nix build. SQLite is the pure Go translation.

**Supply chain.**

* `tailscale.com` and `gvisor` are pinned to pre-release pseudo-versions, as tailcat requires. They get no release notes or security advisories by version number in the usual way.
* Any change to `go.mod`, or to which packages of a module are imported, changes `vendorHash` in `tools/spo.nix`. Without a Nix build it can be computed: `go mod vendor -o /tmp/v && nix hash path /tmp/v`.
* CI (`.github/workflows/validate-nix.yml`) runs `govulncheck` on x86_64-linux for pushes and pull requests to `main` and `develop`, and for tags. There is no scheduled run, so a new advisory is seen only at the next push. Actions are pinned by tag, not by commit.

### Platforms

Linux is supported. macOS (arm64 and amd64) builds and vets but has not been run on a Mac. Windows is not supported and the binaries refuse to start there. The flake check `spo-cross` cross-compiles for all of them; see [supported systems](../reference/supported-systems-and-networks.md#the-spo-binary).

### Build health

* Tests that rely on file ownership or permissions fail when run as root (`mountfile`, `config`, `nodefiles`).
* `TestRemovedKeyFloodLeavesNoEndpoints` fails often (a dial is reset before it completes), with tailcat v0.7.0 and v0.8.0 alike, and some lease and timing tests fail on a loaded machine.

## Recommendations, in order

1. `nix flake update nixpkgs-go` (required: see [tailcat v0.8.0](#tailcat-v080)), then let CI run `spo-tests`, `spo-cross` and `govulncheck` before release.
2. Run `spo` on a Mac before calling macOS supported.
3. Read ledger data from a node on a public network once ([checklist](./node-socket-checklist.md)); gouroboros was checked on a local one.
4. File upstream reports U1, U3 (what is left of it, with the race) and U4.
5. Run `govulncheck` on a schedule, and pin GitHub actions by commit.
