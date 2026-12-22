status: final
commit: 8210f9d (security fixes: 26a7362; merged feature tip: 556a682)

# Worker review6: round seven, second part (gRPC wire, signing session, app/custody)

Reviewed in the order asked: (1) the gRPC wire, (2) the signing aggregate, (3) the move to `app/custody`. Part (4) was X8 to X10, which the tip has.

| Id | Severity | Finding | State | Test (each seen failing without the fix) |
| --- | --- | --- | --- | --- |
| X11 | medium | gRPC answers calls that it refuses by itself (content type, no host, headers too long) before `tapCall` counts them, and keeps the answers until they are written. An enrolled peer that sends them and does not read held 79 MiB here for 50 KB sent. Also in `party serve` and in the relay's questions. | fixed: `grpcwire/frames.go` counts frames before gRPC reads them (SPO-Xpeerlink-SEC-865) | `TestCallsThatGRPCRefusesAreCounted`; `TestFramesAreCounted` is new with the code |
| X12 | low | `party serve`: a connection that ended while its hello was checked was registered afterwards, ended a newer one of the same party and stayed listed. | fixed | `TestAConnectionThatEndedDuringItsHelloReplacesNothing` |
| X13 | low | `relay check`: data race on the handshake's result when it gave up at its deadline. | fixed | `TestACheckThatGivesUp` (with -race) |
| X14 | low | A session that was discarded and opened again has the same first version, so the old one could be written over it. Commands take turns, so no way to reach it was found. | fixed: id and body are compared too (SPO-Xparty-INV-845) | `TestASessionIsNotWrittenOverItsSuccessor` |

* Custody move: compared with the commands before it (order of questions, refusals, destruction of secrets, keys beside an error). No finding.
* GRPC-2 is closed. GRPC-6 is closed with a bound and not by acceptance: 1000 small frames a second, 10000 at once.
* Review page, "Round seven": X11 to X14, areas O, P, Q. Its intro and ADR 0018 are amended.

## Checks

On 26a7362:
* full suite: 145 packages passed, 0 failed
* -race: 21 packages passed, no race (multi-party, signing, poolops, custody, grpcwire, tailcat)
* archtest with `plainlayout`, and `test/releasetags` with the release tags: passed

On 8210f9d, whose Go code differs from 26a7362 by one line of a test (`s3client/hostile_test.go`, from the tip):
* gofmt, build, darwin/arm64 build, vet: clean
* objstore, archtest, peerlink, grpcwire, tailcat, signings: passed. The full suite was not repeated.
* specctl coverage: 3409 requirements, 0 errors. linkcheck: 0 broken.

## For the merge

* `spec/domain/use-cases.md` is generated: on conflict run `specctl.py index`.
* The frame bound is newer than the simulated-network journeys on the gRPC wire: they have not run with it.

## Not reviewed

* The transaction builder on gouroboros' types.
* gRPC over a real network (GRPC-1), and the gRPC library beyond how its server reads frames.
