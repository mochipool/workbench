# ADR 0018: gRPC for every link between spo processes

Status: accepted, 2026-12-22 (GitHub issue #79; the owner decided that every link from one `spo` to another speaks gRPC). Built. It has been tested in one process, between two processes on one machine and over an in-process DERP server, and **not yet between real machines** (GRPC-1 of the [concerns register](../../development/go-reference-implementation-concerns.md)); the independent security review that the issue asks for is done (GRPC-2, area O of [round seven](../../development/security-review-2026-12.md)). It changes how bytes travel. The envelope of [ADR 0005](./0005-party-envelope-and-signing-policy.md), the cards, and the admission of [ADR 0016](./0016-one-binary-peer-mail.md) are what they were.

## Context

`spo` had two hand-written wire protocols between its own processes, and a third exchange borrowed from the relay library. Each had its own frames, limits, keep-alive and way to end. Each new kind of exchange would have needed another.

### Inventory

Every channel on which one `spo` process talks to another, and the neighbours that look like one:

| Channel | Before | Now |
| --- | --- | --- |
| **Peer link** in the tunnel (`spo session`, `spo serve`, the TUI's session) | a type byte and a 4-byte length: hello, envelope, acknowledgement, refusal, ping; four unanswered at most | `spo.peerlink.v1` |
| Signing requests and answers, proofs asked and revoked, rotation, relink, what a holder keeps | sealed envelopes on the peer link, which does not know what they mean | the same: opaque bytes in `Envelope`. There is no call for a holder or for a signer alone |
| **`spo party serve` and `spo party connect`** (deprecated) | a second protocol: a 4-byte length, a hello first | `spo.coordinator.v1`; the commands stay |
| **`spo relay check`** | the handshake of a DERP client, which displaced a running tunnel of the same key | `spo.relay.v1`, on the relay's one TLS port |
| A command or the TUI, to a session that runs | **does not exist.** There is no socket. Commands take turns on the store, and the TUI runs its session in its own process | not built, see [below](#no-local-control-service) |
| The pipe to the key-writer helper | parent and child of one program, one exchange | stays: it is not a service |
| The packets of the tunnel through a DERP server, STUN; chain providers, the node socket, S3, Vault, KMS, security keys | protocols of other parties | stay |

## Decision

### 1. One contract, three services

The contracts are `spo/api/spo/*/v1/*.proto`. The code generated from them is checked in, below `internal/adapters/grpcwire`.

| Service | Mode | Calls |
| --- | --- | --- |
| `spo.peerlink.v1.PeerMail` | two devices in a session | `Deliver` and `Collect`, both streams in both directions: the dialler's envelopes and their receipts, the listener's envelopes and theirs. Each is called once on a connection and lasts as long as it |
| `spo.coordinator.v1.Coordinator` | `party serve` and `party connect` | `Submit`, one envelope and its answer; `Collect`, a stream of what the coordinator has for the signer |
| `spo.relay.v1.Relay` | a member asks its private relay | `Check`, one question: is this key admitted |

A stream is used where the exchange lasts, a unary call where it is a question and its answer.

### 2. The rules

1. **gRPC is an adapter.** The domain, the ports and the use cases import nothing of gRPC or protobuf. Four packages speak it, and an architecture test lists them with what each uses (SPO-Xpeerlink-SEC-901).
2. **What is signed or sealed stays opaque bytes.** No signature is made or checked over a protobuf encoding, which is not canonical. The formats of envelopes and cards, and their golden tests, did not change.
3. **Authenticity does not come from gRPC.** The tunnel proves the peer's node key; the signed Hello binds it to an enrolled party; each envelope is checked in full. gRPC runs without TLS of its own on the tunnel. Nothing that a call says, its headers included, is taken for who the peer is.
4. **The signed Hello comes before HTTP/2.** It is the handshake of gRPC's transport credentials. gRPC makes its HTTP/2 connection only from what the handshake returns, so a peer that did not pass has no HTTP/2 parser, no header and no call to reach (SEC-902).
5. **Every limit is kept or tightened, and written down** (SEC-205, SEC-903, SEC-905 to SEC-907). No compression, reflection, channelz, health service, gRPC-Web or gateway is linked.
6. **No port is opened for it.** The two services between devices are served on the tunnel's virtual listener. The relay's is served on the TLS port it already had, chosen by ALPN.
7. **Versions are package names.** The Hello names the service it wants, `spo.peerlink.v1`. Decoding is strict: an unknown field is refused, so a change of a message is a new package. A peer of another version is refused and the operator reads that an update is needed (IF-901).
8. **One protocol.** The old frames are deleted, there is no fallback and no negotiation.
9. **The generator is pinned** by version and SHA-256 (`tools/gen-proto.sh`), and a test finds a contract that was changed without it (IF-902).

### 3. The relay's question

A tunnel key is not a TLS key, so the member proves it before HTTP/2: the relay sends a key of its own, and the member answers with a box made by its tunnel key over a label and a secret exported from this TLS connection. A proof is therefore good on one connection and for this purpose, and whoever sits between cannot use it. The relay's packets go on as they did. This check, unlike the old one, does not displace a tunnel that runs under the same key.

### No local control service

The brief asked whether commands need a gRPC service of a running session on a Unix socket. Not now. No journey needs it: commands take turns on the store. And it would be new authority. Whoever reaches the socket would act in an unlocked workspace without unlocking it. A check of the peer's user id does not settle that, because the unlock protects against programs of the same user as well. It needs a design of its own first (GRPC-3).

## Alternatives

| Alternative | Why not |
| --- | --- |
| Keep the two framings | They were small and worked. But every new exchange would be hand-written again, with its deadlines, flow control and versions. The owner decided. |
| The Hello as a first RPC, enforced by an interceptor | An admitted tunnel key without a valid Hello would then reach the HTTP/2 stack. |
| gRPC's own TLS inside the tunnel | A second identity to manage and to bind to the first. |
| Typed messages for signing requests and answers | They would be signed over an encoding that is not canonical, or be encoded twice. |
| ConnectRPC, or gRPC over HTTP/3 | Another implementation of the same contract with fewer users, or a transport the tunnel does not need. |

## What it costs

* **Modules.** Two are direct: `google.golang.org/grpc` v1.86.0 (2026-12-11, the newest) and `google.golang.org/protobuf` v1.36.12 (2026-08-10, the newest; the ledger libraries linked it already). They pull in `google.golang.org/genproto/googleapis/rpc`, generated messages only, of 2026-10-26. The same maintainers release all three. `golang.org/x/net` was linked before, and gRPC now uses its HTTP/2 framer and HPACK decoder.
* **Size and start-up.** The release build (linux/amd64, release tags, `-s -w`) of the same tree without and with this change: 59,789,472 and 61,870,240 bytes, 2.1 MB more. From the start of the process to the refusal of an unknown flag, the command tree built: 19.9 ms and 21.2 ms (median of 150 runs each).
* **Attack surface.** An HTTP/2 and HPACK implementation now reads what an authenticated peer sends. HTTP/2 has a history of cheap floods (reset, ping, settings, continuation). What bounds them: only an enrolled party that passed its Hello, or on the relay an admitted key, gets there; each call is counted before gRPC makes anything for it, and one too many ends the connection, so opening and resetting calls gains nothing; headers are limited to 8 KiB; windows are fixed; the peer's connections are rationed by the listener before any of this. An enrolled peer that sends floods of other frames can still cost processor time until the operator revokes it.
* **Things that gRPC brings along.** It reads `GRPC_*` environment variables. Its use of `golang.org/x/net/trace` registers two pages on Go's default HTTP mux, which no server of `spo` serves (GRPC-4).
* **Both sides must update.** A device of this version and an older one do not connect. Nothing is lost: the mail waits in the outbox.
