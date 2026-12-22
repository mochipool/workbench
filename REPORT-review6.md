status: interim
commit: 26a7362 (merged feature tip: 0ee88b1)

# Worker review6: round seven, second part (gRPC wire, signing session, app/custody)

The review is done and the fixes are committed. The full suite, the race run and the static checks are still running on this commit: do not merge before the final report.

| Id | Severity | Finding | State |
| --- | --- | --- | --- |
| X11 | medium | calls that gRPC refuses by itself were not counted: 50 KB from an enrolled peer held 79 MiB | fixed, SPO-Xpeerlink-SEC-865 |
| X12 | low | `party serve`: a connection that ended during its hello replaced a newer one | fixed |
| X13 | low | `relay check`: data race when it gave up at its deadline | fixed |
| X14 | low | a signing session could be written over its successor of the same version | fixed, SPO-Xparty-INV-845 |

Each has a regression test, seen failing without the fix. The custody move: no finding. GRPC-2 and GRPC-6 are closed in the register.
Not reviewed: the transaction builder on gouroboros' types.
