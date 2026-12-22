# Dependency and security review (spo)

Date: 2026-12-22. Scope: the Go module in `spo/`. Rule applied ([ADR 0016](../explanation/adr/0016-one-binary-peer-mail.md), decision 8): the standard library first; a module only for what is hard or risky to write.

**How this was judged.** `go list -m -u -retracted -json all` for versions, dates, deprecations and retractions; `go list -deps` and the module cache for what is linked and why. **`govulncheck` was not run** (vuln.go.dev is not reachable from the review environment), so this review makes no claim about known vulnerabilities. No module is called "archived": nothing in the module metadata says so for a direct dependency, and repository pages were not consulted. "Latest" is what the module proxy reported on the date above.

Other work was in flight at the same time (relay removal, the Blockfrost replacement, moving the backup sink off the AWS SDK). Rows and counts below describe the tree before that work is merged.

## Direct modules

| Module | Purpose here | Used in (non-test) | In use (date) | Latest (date) | Verdict | Reason |
| --- | --- | --- | --- | --- | --- | --- |
| `filippo.io/age` | envelope and node-key encryption | `adapters/envelope`, `adapters/nodeage` | v1.4.0 (2026-12-01) | same | keep; upgraded from v1.3.2 | a reviewed encryption format |
| `github.com/awnumar/memguard` | locked, wiped memory for secrets | `platform/secret` | v0.23.0 (2025-08-27) | same | keep | guard pages and canaries are easy to get wrong |
| `github.com/fxamacker/cbor/v2` | CBOR for envelopes, sealed records, FIDO2 data | `platform/seal`, `adapters/{envelope,fido2cli,sqlitestore}` | v2.10.0 (2026-10-28) | same | keep | a parser of untrusted input with configurable limits; the standard library has no CBOR |
| `github.com/blinklabs-io/gouroboros` | Cardano ledger types and node-to-client protocols | `adapters/native`, `native/n2c`, `native/hotkeys` | v0.219.0 (2026-11-10) | v0.227.2 (2026-12-18) | keep; upgrade is its own work | see [Upgrades not taken](#upgrades-not-taken) |
| `github.com/blinklabs-io/bursa` | Cardano key derivation and key files | `adapters/native` | v0.26.0 (2026-11-19) | v0.32.0 (2026-12-21) | keep; upgraded from v0.25.0 | newest release that stays on gouroboros v0.219.0 |
| `github.com/blinklabs-io/go-bip39` | mnemonics | `adapters/native/software_keys.go` | v0.2.1 (2026-10-20) | same | keep | key derivation must match other wallets exactly |
| `github.com/tailscale/tailcat` | peer-to-peer tunnel | `adapters/tailcat`, `tailcat/stream` | v0.7.0 (2026-09-18) | v0.8.0 (2026-11-23) | keep; upgrade ready, not merged | see [Upgrades not taken](#upgrades-not-taken) |
| `tailscale.com` | what tailcat is built on (keys, DERP, netstack) | `adapters/tailcat`, `tailcat/stream` | v1.103.0-pre (2026-09-16) | v1.106.7 (2026-12-16) | keep; follows tailcat | version is dictated by tailcat; a pre-release pseudo-version |
| `gvisor.dev/gvisor` | TCP abort on streams | `adapters/tailcat/stream/stream.go` | 2026-09-15 | 2026-12-22 | keep; follows tailcat | part of the tunnel's netstack |
| `go4.org/mem` | read-only byte view that tailscale's key constructors take | `adapters/tailcat/keys.go`, `stream/keys.go` | 2024-05-01 | same | keep | `tailscale.com` links it anyway. Avoiding it means passing a private key through a hex encoding |
| `golang.org/x/crypto` | Argon2id, XChaCha20-Poly1305, BLAKE2b | `platform/seal`, `domain/*`, `app/multisig`, `adapters/native` | v0.62.0 (2026-12-15) | same | keep; upgraded from v0.59.0 | none of the three is in the standard library |
| `golang.org/x/sys` | `openat`, locks, `mlock`, process hardening | `platform/secret*`, `adapters/{layoutdir,filebag,config,cli,tui}` and others | v0.51.0 (2026-12-02) | same | keep; upgraded from v0.50.0 | `syscall` is frozen and incomplete |
| `modernc.org/sqlite` | the sealed store | `adapters/sqlitestore` | v1.64.0 (2026-12-01) | same | keep; upgraded from v1.62.0 | an embedded database, without cgo |
| `github.com/spf13/cobra`, `pflag` | command tree; the TUI is generated from it | `cmd/spo`, `adapters/{cli,tui}`, `platform/uihint` | v1.10.2 (2025-12-03), v1.1.0 (2026-10-29) | same | keep; pflag upgraded from v1.0.10 | standard `flag` has no command tree |
| `charm.land/bubbletea/v2`, `lipgloss/v2` | terminal UI | `adapters/tui` | v2.4.1 (2026-12-16), v2.1.1 (2026-11-15) | same | keep; bubbletea upgraded from v2.1.1 | terminal handling |
| `github.com/charmbracelet/x/ansi` | text width and truncation | `adapters/tui` | v0.12.0 (2026-11-26) | v0.12.1 (2026-12-15) | keep (replaces go-runewidth) | the renderer already measures with it |
| `rsc.io/qr` | QR codes | `adapters/qrcode` | v0.2.0 (2018-06-05) | same | keep; watch | last release is from 2018. It is small, has no dependencies and only encodes our own data. Rewriting Reed-Solomon placement gains nothing |
| `github.com/mattn/go-runewidth` | text width | was `adapters/tui` | v0.0.30 | v0.0.33 (2026-12-11) | removed as a direct dependency | still linked through `x/ansi` |
| `github.com/btcsuite/btcd/btcutil` | bech32 encoding of age keys | was `adapters/envelope` | v1.2.0 (2026-05-14) | same | replaced by `internal/platform/bech32` | 80 lines, BIP-173 vectors. Still linked through bursa and gouroboros |
| `github.com/aws/aws-sdk-go-v2` (+ `config`, `credentials`, `service/s3`), `smithy-go` | S3 backup sink | `adapters/objstore/s3` | v1.48.0 and matching (2026-11) | v1.51.1 and matching (2026-12-17) | remove (in progress elsewhere) | `adapters/objstore/s3client` does the job with the standard library. These were listed as `// indirect` until `go mod tidy` |

## Notable indirect trees linked into `spo`

Package counts are from `go list -deps ./cmd/spo` under the release tags, except for the trees the tags cut.

| Tree | Pulled by (import chain) | Can it be cut? |
| --- | --- | --- |
| AWS SDK v2 and smithy (about 100 packages) | `adapters/objstore/s3` | yes, by moving the sink to `s3client`. No build tag helps: `ts_omit_aws` alone saves 4 KB |
| `consensys/gnark-crypto` (12) | `adapters/native` → bursa; also `gouroboros/ledger/leios` and `plutigo` | no, short of forking the ledger libraries |
| `google.golang.org/protobuf` (27), `utxorpc/go-codegen` | `gouroboros/ledger/*` → `utxorpc/.../cardano` | no; every ledger era imports it |
| `plutigo` (7) | `gouroboros/ledger/*` | no |
| `pkg/sftp`, `tailscale/gliderssh`, `u-root`, `creack/pty` | tailcat's SSH and SFTP server | **cut**: `ts_omit_ssh` |
| `coder/websocket` | `tailscale.com/util/eventbus` debug pages | **cut**: `ts_omit_debugeventbus` |
| `tailscale/web-client-prebuilt` | `wgengine/netstack` → `ipn/ipnlocal` → `client/web` | **cut**: `ts_omit_webclient` |
| `godbus/dbus` | `tailscale.com/net/dns` | **cut**: `ts_omit_dbus` |
| `mdlayher/netlink`, `jsimonetti/rtnetlink` | `tailscale.com/net/netmon` | no; needed to follow network changes |
| `tailscale/wireguard-go`, `gvisor` | tailcat | no; they are the tunnel |

### Effect of the release tags

`spo/release-tags.txt` omits every optional `tailscale.com` feature except `netstack`, `gro`, `bakedroots` and `useproxy`. Measured on linux/amd64, `CGO_ENABLED=0`, `-trimpath -ldflags "-s -w"`; module counts are the `dep` lines of `go version -m`.

| Build | Binary | Linked modules |
| --- | --- | --- |
| before this review (no tags) | 68.1 MB | 103 |
| after upgrades, no tags | 68.5 MB | 103 |
| after upgrades, release tags | **63.6 MB** | **88** |

The size gain is modest. The reason to do it is the code that is no longer there: an SSH server, an SFTP server, a web client, UPnP/NAT-PMP parsing of LAN traffic and log upload, in a process that holds keys.

Behaviour that changes: no port mapping, so a few more connections stay on the DERP relay instead of going direct. tailcat's own release binaries omit it too. `HTTPS_PROXY` support is kept.

* `tools/spo.nix` builds with the tags.
* `internal/archtest` fails if the file drifts from tailscale's feature registry (a new feature, or a misspelt tag), or if the release links a cut tree.
* tailscale's test helpers do not compile under the tags, so the test suite runs untagged and `test/releasetags` runs the tunnel once as shipped.
* A plain `go build` without `-tags` gives the larger binary.

## Deprecated and retracted modules in the graph

None is linked into `spo`.

| Module | State |
| --- | --- |
| `github.com/pierrec/lz4/v4` v4.1.26 | the version in use is retracted (data loss in `ReadFrom` and `WriteTo`); reached only from test builds through `tailscale.com/tstest/integration` |
| `github.com/charmbracelet/{bubbletea,lipgloss,bubbles}` (v0 paths) | deprecated for the `charm.land` paths |
| `github.com/golang/protobuf`, `go.mongodb.org/mongo-driver`, `github.com/github/fakeca` | deprecated |
| `github.com/aws/aws-sdk-go-v2/feature/s3/manager`, two `GoogleCloudPlatform/opentelemetry-operations-go` modules | deprecated |

## Upgrades not taken

**tailcat v0.8.0** (with `tailscale.com` v1.105.0-pre). It breaks the API: `Server.AllowedClients` and `Server.AddAllowedClient` are gone, replaced by an `AllowClient` hook, and **a nil hook admits everyone**. It also needs go 1.27.4, while the flake's `nixpkgs-go` lock has 1.27.3 and could not be updated from the review environment. A port of both adapters exists as a jj side change, "upgrade tailcat to v0.8.0 (side change, not in the main line)"; the adapter tests (bar the flaky one under [Build health](#build-health)) and `test/multiparty` passed with it. It is worth taking: it fixes the hang in `Close`, and lets a revoked party be dropped from a running tunnel. See the [upstream report re-check](./upstream-tailcat-reports.md).

**gouroboros v0.227.2** (and bursa v0.32.0, which needs gouroboros v0.222.0). From v0.222.0, `Connection.Close` takes a context: three call sites in `adapters/native/n2c` and its test node do not compile. v0.220.4 compiles, but six governance query tests fail (`n2c committee state: query result has 3 items, maximum is 1`, and the same for the constitution and last enacted actions): the reply's shape as we decode it changed. That needs a check against a real node, not only a change to our test node.

**AWS SDK** was left alone because the sink that uses it is being replaced.

## Security posture

**Untrusted input.**

| Input | Parsed by | Bounds |
| --- | --- | --- |
| Envelopes from peers and files | age, then `fxamacker/cbor` | strict mode: no duplicate keys, indefinite lengths or tags; nesting, array and map limits |
| Tunnel frames | our own framing | 1 MiB at most, checked before allocation; connection, rate, idle and lifetime limits |
| Tunnel packets before admission | WireGuard, magicsock, tailcat's registration ping | tailcat's; the ping is read before any proof of the pre-shared key (upstream report U3) |
| Provider replies (JSON) | `encoding/json`, `platform/strictjson` | read through size limits |
| Node replies and transaction files (CBOR) | gouroboros | the library's own decoder; the largest parser we do not configure |
| FIDO2 tool output (CBOR) | `fxamacker/cbor` | nesting, array and map limits |

**Secrets.** Long-lived secrets sit in memguard buffers. Copies that cannot be wiped remain: the age identity (age takes only its bech32 string), the node and pre-shared keys inside tailcat and wireguard-go, and scalars inside `crypto/ecdh`. `runtime/secret` could reduce the last kind once it leaves `GOEXPERIMENT`.

**cgo** is off in the Nix build. SQLite is the pure Go translation.

**Supply chain.**

* `tailscale.com` and `gvisor` are pinned to pre-release pseudo-versions, as tailcat requires. They get no release notes or security advisories by version number in the usual way.
* Any change to `go.mod` changes `vendorHash` in `tools/spo.nix` (three places). Without a Nix build it can be computed: `go mod vendor -o /tmp/v && nix hash path /tmp/v`.
* CI (`.github/workflows/validate-nix.yml`) runs `govulncheck` on x86_64-linux for pushes and pull requests to `main` and `develop`, and for tags. There is no scheduled run, so a new advisory is seen only at the next push. Actions are pinned by tag, not by commit.

### Build health

Found while testing; each also happens on the revision before this review.

* `GOOS=darwin go build ./cmd/spo` fails in `platform/secretfd` and `adapters/layoutdir` (`st.Mode` is `uint16` there). The flake lists `aarch64-darwin`.
* Tests that rely on file ownership or permissions fail when run as root (`mountfile`, `config`, `nodefiles`, `relayconfig`, `mailbox`).
* `TestRemovedKeyFloodLeavesNoEndpoints` fails often (a dial is reset before it completes), and some relay login, lease and reauthentication tests fail on a loaded machine.

## Recommendations, in order

1. Let CI run `govulncheck` on this change before release.
2. `nix flake update nixpkgs-go` (the lock has Go 1.27.3; 1.27.5 is out), then apply the tailcat v0.8.0 change and regenerate `release-tags.txt` (keep `nattraversal`, which that version makes a feature of its own; `tailcat`'s `internal/buildtags` explains it).
3. Finish moving the backup sink off the AWS SDK: it removes five direct modules and the largest unneeded tree.
4. Upgrade gouroboros and bursa as a separate piece of work, checked against a real node.
5. Fix the darwin build.
6. File upstream reports U1, U3 (what is left of it) and U4.
7. Run `govulncheck` on a schedule, and pin GitHub actions by commit.
