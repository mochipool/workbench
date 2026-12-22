status: final
commit: 88e4bb3 (branch `claude/w-fast`, merged with the feature tip ee987a3; the only commit after it adds this file)

# fast: done

**The full suite takes 3:32 to 4:13 on 4 cores (goal: under 10 min), the fast tier 1:42 to 1:44 (goal: under 2 min).** Three full runs in a row are green.

## Before and after

Wall seconds of the package. "Before" is 7fdfea4, run in three parts side by side; "after" is the range of the three final runs in one `go test ./...`. The tree has also grown (155 to 186 packages).

| Package | Before | After |
| --- | --- | --- |
| cmd/spo | 670 | 154 to 167 |
| adapters/sqlitestore | 582 | 80 to 89 |
| test/multiparty | 135 | 50 to 52 |
| adapters/tailcat/stream | 107 | 75 to 77 |
| domain/layout | 51 | 21 to 25 |
| adapters/cli | 49 | 33 to 34 |
| adapters/storeaudit | 38 | under 1 |
| adapters/tailcat/peertunnel | 26 | 11 to 12 |
| ports/labels | 21 | under 1 |
| test/releasetags | 21 | 15 to 16 |
| whole suite, wall | not run in one piece; `cmd/spo` alone 11:47 with the build | 3:32 to 4:13 |
| whole suite, CPU | about 54 min (your figure) | 7:34 to 10:23 (user + sys) |

CPU was measured per part, not per package: `cmd/spo` 9:53 user before; I have no "after" of it alone.

## What was made parallel

Only the long tunnel tests, with `t.Parallel()`: tailcat/stream, tailcat/peertunnel, test/multiparty, test/releasetags. They wait; they do not compute. No test of `cmd/spo` is parallel: they replace process globals and pass descriptor numbers.

## What was made cheaper, and what keeps it out of a release

* Key derivation in test binaries (already merged, c79c94b). `test/cheapkdf` is reachable from tests only; `internal/archtest` checks the imports and that no program links it, and `TestTheBuiltProgramRefusesACheapWorkspace` checks the built program. Tests about the cost keep the real one. SPO-Xunlock-INV-980.
* Sessions in `cmd/spo` and `cli` tests look into the outbox every 100 or 50 ms, not every 3 s. **Product code touched:** the field `LinkOps.OutboxPoll` and the variable `outboxPoll` in `cmd/spo/party.go`, zero in the program, which means the 3 s default. No flag or setting reaches it. No security timeout changed.
* `TestEveryBitFlipIsRefused` flips in place; it still flips every bit.

## Tiers (docs/development/handoff.md)

Fast: `go test -short -p 8 ./...`, plus archtest at `-count=1`. Full: at a merge. Opt-in: `SPO_PROCS=1` and the real services. Every skip under `-short` says `long: <reason>`. At the default `-p 4` the fast tier was last measured at 1:59, on an older tree: use `-p 8`.

## Flakes

In every row the TEST was wrong; I found no product fault. "Loaded" means one test per process beside 4 to 12 busy loops.

| Test | Reproduced | Cause | Fix | Loaded, after |
| --- | --- | --- | --- | --- |
| (a) TestMailExpiredIsShownAndNeverSent | 3 of 600 | as diagnosed: the clock moved before the session noted its start | `join` returns once the session has read its start time | 0 of 900 |
| (b) TestPeerLinkThreePeersAStrangerAndARevocation | **not by itself**: 0 of 309, on old and new code | inferred: alice's reset to the revoked carol is lost while her tunnel is rebuilt, so carol notices after the 45 s silence limit, and the test gave 12 s. With resets dropped on purpose the old test failed 1 of 3, the new one 0 of 3 | wait up to a minute for the notice, then 12 s in which carol may never come back (before, only the last state was checked) | 0 of 40 |
| (c) TestTwoDialersWithOneNodeKey | 1 of 60 | two endpoints hold one key on purpose; the relay serves the one that wrote last, so a dial can be lost | five tries, not two, each on a new tunnel; the context is longer to fit them | 0 of 120 |
| (d) TestPTYScreenLock | 7 of 60 | the helper judged the terminal's bytes when the process ended, before its reader had the last ones | the exit is announced when the output is read; this covers every PTY test | 0 of 100 |
| (e) TestPeerLinkUnderReleaseTags | 2 of 60 | your finder's guess fits: crossing connections settle on one, and an envelope on the losing one is not acknowledged. The port's contract has the caller send again; the test sent once | sends again, as `peerporttest` does | 0 of 40 |
| (f) TestProofDiallingUnderTheListenKeySilencesTheListener | 6 of 60 | see below | the shape is set up anew, four times at most | 0 of 60 (6 runs needed a second round) |
| TestJourney04AskAndAnswer (found here) | 1 of 3 full runs | `--valid-for 5d` is "5 days left" in the first second and 4 after it; the faster journeys can hit that second | 119h | 8 repeats, no load |
| walletproof TestStrictParserBoundsAreCheckedBeforeAllocation (found here) | 1 of 3 full runs; alone 0 of 3000 | inferred: the counter is of the whole process, so runtime allocations were charged to the parser | the least of five measurements | 0 of 3000 |

**(f): a timing test, not a window in the product.** The test starts two engines under one key itself, through the raw `stream` API. The program derives a dial key of its own for each peer, and refuses a second engine under a live key (`ErrKeyLive`, tested in `tunnel_test.go`; SPO-Xpeerlink-INV-203). The relay's source (`derpserver.go`, `lastWriterIsActive`) serves whichever of two same-key clients wrote last. That the listener's late write is what wins is read from that source, not observed.

`TestJourney10LostOwnDevice`: not touched; 97f029d is in the tree.

**For the security reviewer (behaviour, not a fault):** a revoked party whose reset is lost can show the revoker as online for up to 45 s. The revoker's side is cut before `Refresh` returns, as SEC-204 says.

## Checks on 88e4bb3

* `go test -count=1 -timeout 150m ./...` three times in a row: 147 packages pass, 39 have no tests, 0 failures, each time.
* Earlier rounds were not clean: f906c69 had one failure in three runs (Journey04), ff0e708 one in three (walletproof). Both are fixed above.
* `go test -short -count=1 -p 8 ./...` twice: 147 pass, 0 failures.
* `cmd/spo` with `-race`: pass, 9:12, no race reported. `SPO_PROCS=1 -run '^TestProcs'`: 7 pass, 5:47.
* gofmt, build, darwin/arm64 build and vet clean; plainlayout archtest and release-tags tests pass.
* Spec coverage 0 errors (3415 requirements), linkcheck 0 broken.

## Not done

* The feature tip has moved by 11 commits since ee987a3; they are not merged here.
* `domain/layout`, `objstate` and `objlease` (about 20 s each) were left: off the critical path, and the last two run on real or stepped lease times.
* No test was removed or moved to another package. One was renamed: `TestNewSlotsUseTheWeakestAcceptedParameters` is `TestNewSlotsAreCheapAndOpen`.
