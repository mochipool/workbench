status: final
commit: f516504 (branch claude/w-grpc; this file is the only change after it)

grpc: done

**Done.** The peer link, `party serve`/`party connect` and `relay check` all speak gRPC. The old framings are deleted, with no fallback. ADR 0018, spec, register, release note and docs are written; HANDOVER.md is deleted. Contains 77a1ecce and the feature tip up to 1e414ea. The tip has since moved to 1b5feb4 (35 commits): not merged or tested here. A trial merge conflicts in: docs/development/go-reference-implementation-concerns.md, docs/explanation/adr/README.md, spec/domain/use-cases.md, tools/spo.nix.

**When you merge:** 1b5feb4 changes go.mod too (gouroboros, bursa), so NEITHER side's vendorHash is right afterwards. Recompute it: `nix build .#spo.unwrapped.goModules` prints the right one. Regenerate use-cases.md with `specctl.py index`; the other two documents are plain unions.

**Tests on f516504**
- `go test -count=1 -timeout 150m ./...`: 142 packages passed, 0 failed (36 have no tests).
- gofmt, build, vet, darwin/arm64 build: clean. archtest with plainlayout, and releasetags: passed.
- `-race`: grpcwire, peerlink, tailcat/..., app/{peerlink,session,mail}, test/multiparty: passed.
- `SPO_PROCS=1 -run TestProcs ./cmd/spo`: passed. The cmd/spo journeys ran in the full suite, without -race.
- Spec coverage 0 errors, 0 broken links, gen-proto `--check` current.
- Fuzz, 30 s each: FuzzReadHello 178k and FuzzPeerMessages 177k execs, no findings. Short runs.
- Not run: `nix flake check` and the full nix build. Opt-in tests that need outside services skip.

**A bug found late, please look at it in the review.** TestTheLastAnswerArrives failed under load. A call that reached the listener while it was closing was refused, so the dialler aborted and lost an acknowledgement in flight. No mail was lost (it is sent again). Fixed: such a call now ends in order. TestACallWhileLeavingEndsInOrder fails without the fix; the stress loop went from 5 of 8 failing processes to 0 of 8. Related and left as is: a receipt that a slow peer delays over 250 ms is dropped if the link closes then; the sender sends again.

**Regression tests for the multi-party change**
- peerlink/hostile_test.go: 24 protocol violations (unknown method, service or version, oversized, unknown field, compressed, no deadline, resets, pings), stalled message, age, no call before the hello, replay on another connection, other version, peer text not shown, a peer that never reads.
- tailcat/unit_test.go: the same for the coordinator. relay_test.go: a proof is good on one connection; an older relay is named; a running tunnel is undisturbed.
- grpcwire_test.go: golden hello bytes, strict codec. archtest/grpc_test.go: importers, banned gRPC packages, generated code current.
- The existing test/multiparty and TestProcs journeys now run over gRPC.

**Inventory**
| Channel | Now |
|---|---|
| Peer link (session, serve, TUI) | spo.peerlink.v1 |
| Signing, proofs, rotation, holder traffic | opaque sealed bytes on the peer link; no calls of their own |
| party serve / connect (deprecated) | spo.coordinator.v1 |
| relay check | spo.relay.v1, by ALPN on the relay's TLS port |
| Command or TUI to a running session | does not exist, not built: it would act in an unlocked workspace without the unlock (GRPC-3) |
| Key-writer helper pipe | stays: parent and child, not a service |
| DERP/STUN, chain, S3, Vault, KMS, security keys | other parties' protocols, out of scope |

**Decisions.** The signed hello is gRPC's transport credentials, so an unauthenticated peer never reaches HTTP/2. No signature covers protobuf. Unknown fields are refused, so a message change is a new package version. Versions do not mix: every device in a group must update, and the relay too for `relay check`. New limit: a peer connection is remade after 24 h.

**Modules.** go.mod changed: google.golang.org/grpc v1.86.0 (new), google.golang.org/protobuf v1.36.12 (was indirect), genproto/googleapis/rpc 20261026165753 (indirect). vendorHash is updated, not stale: nix built the modules derivation with it. The previous committed hash did not match what I computed by hand for my original base 7fdfea4; I did not look into why.

**Cost** (at feature tip e2b34f7, with and without gRPC): binary 59,789,472 to 61,870,240 bytes; start-up 19.9 to 21.2 ms median.

**Issue #79.** Settled: all scope items and rules except the last. Open: the independent security review (GRPC-2).

**Only real machines can confirm** (GRPC-1): two devices over a public DERP server, a slow or lossy path, a connection held for days, `relay check` against a remote relay. Minor rows: GRPC-4 (GRPC_* variables, x/net/trace), GRPC-5 (`relay check` ignores an HTTP proxy), GRPC-6 (frame floods by an enrolled peer cost processor time).

**Outside my scope:** docs/development/remote-worker.md still tells workers to read HANDOVER.md; it goes when the build-out ends.

