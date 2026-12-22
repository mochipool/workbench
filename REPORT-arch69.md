status: final
commit: 606ad52 (branch claude/w-arch69, on feature tip ee987a3a)

# Audit step 10 (D8) and the rest of step 2 (D6)

Both are done. D6 and D8 are closed in the audit, and `clockDebt` and `innerStdDebt` are empty (the second is deleted).

## (B) Replay quota
* `party.AcceptedIDs` has the expiry, the share of one sender and the cap; `partystore` reads and writes the record. ErrReplay and ErrReplayFull are the domain's, with aliases in `ports`.
* It stands beside `party.Registry`, not inside it: it is a record of its own that changes with every envelope.
* Bytes unchanged: `testdata/replay-before-domain.txt` was written by the old code before the change. The older form without senders is read too.

## (A) Time, randomness, adapters
* `ports.Clock` did not grow. The timers are a port beside it, `ports.Timers` (monotonic reading, timer, ticker), so use cases that only date a record do not carry them. `ports.IDSource` gives the random ids. `systemclock` implements all three.
* The lease renewal, turns and session waits are on `Timers`. No use case assumes the system clock when none is given any more.
* `tokenmeta.Build` takes no context.
* `adapters/chainguard`: the sync gate and the freshness check, with tests of their own.
* `adapters/location`: parsing, this computer's record, the working directory, the file in a directory. `cmd/spo/location.go` went from 900 to about 600 lines and STAYS in the root: what is left calls use cases of `app/workstate` and implements CLI interfaces, which a driven adapter may not do.
* New tests on a clock moved by hand (`porttest.ManualTimers`): lease renewal, a busy writer's rest, a stale state, a peer's share, faults, away.

## Not done
* The suites of `objstate` and `objlease` still run in real time, so they are NOT faster, which the step hoped for.
* The deadlines of a `context` and the `Sleep` function of `txconfirm` and `txsettle` are not behind `Timers`.

## Checks
The full suite ran on 1c1991e: cmd/spo 356 passed, 22 opt-in skips (real S3, Vault, netlab, procs, GPG, MoveIsKilled); 147 other packages ok, 2 FAILED:
1. `test/parity`: my fault, its tests gave the air-gap use cases no clock. Fixed in the tests.
2. `adapters/tailcat` TestFirstFrame: not from this work. The test ended under its own senders; stressed, it failed 50 of 4000 on ee987a3a and 53 of 4000 here. It now waits for them: 0 of 4000.

606ad52 changes only those two test files. On it: both packages pass, archtest in both layouts, vet, coverage 0 errors. The whole suite was not run again.
On 1c1991e also: -race on domain/party, partystore, session, workstate, chainguard, location; darwin build; releasetags; links 0 broken.

No go.mod change, no stored format or wire form change. `app/multisig` and `domain/signing` untouched; of `cli/party_*.go` only one line and its import in party_fixture_test.go.
Merge note: a new test that builds a `cli.Env` and runs a session must set `Timers`; `mailsession.Session` refuses to run without.
