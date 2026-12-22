# Handover: worker `ticker`

## Task

Verbatim brief:

> Read /home/user/ws/WORKER.md first and follow it. Your name: `ticker`. Workspace: /home/user/ws/ticker. Spec id block: 540-559. Register prefix: TIC.
>
> Project: `spo`, a single-binary Cardano stake-pool-operator tool in Go (spo/). Task (GitHub issue #77, item 6): the upstream scripts (gitmachtl/scripts; read the spec corpus under spec/ — spec/README.md explains it — for the pool registration script's "ticker protection" requirements; never re-derive upstream behaviour without updating the corpus) ask a ticker-protection service before a pool registration whether the ticker in the pool metadata is reserved for another pool. `spo` does not. Build it the way this project treats third parties (docs/reference/hosts.md, docs/development/architecture-audit.md step 8, spec/extensions/Xhosts.md): the service's host is a setting the operator chooses, with "off" accepted; decide the default from the project's rule that there are no points of centralisation and that offline mode contacts nothing — if a built-in default host is kept it must be announced, listed in hosts.md and pass `TestEveryBuiltInHostIsKnown`; I lean to: off by default, with the registration review saying "the ticker was not checked against a protection list" and how to switch it on. When on: before `pool register` (first registration and re-registration with a changed ticker) the answer is shown in the review ("ticker XYZ is free / is registered to pool <id> / the service did not answer"); a reserved ticker for another pool is a warning the operator must acknowledge, not a hard stop (the chain does not enforce tickers); a service that is down never blocks. The response is hostile input: bounded size, strict parsing, timeouts, no redirects to other hosts, text sanitised before it is printed. Hexagonal: a port in `ports`, an HTTP adapter, a stand-in for tests under the existing test stand-ins, wired only in cmd/spo. Do not touch `adapters/cli/party*.go`, `app/multisig`, `app/mail`, `domain/party`, `domain/mail`, and keep edits to `app/poolops/witness_ops.go` and `adapters/cli/poolwitness.go` out (another worker edits them): the check belongs to the registration command before signatures are collected. Tests: adapter tests against the stand-in (free, taken, malformed, huge, slow, redirect), an end-to-end test in cmd/spo for on/off/down, the offline "contacts nothing" test still passing. Update task-coverage.md, spo-toml.md, hosts.md, the registration how-to.

Later instruction from the coordinator: move to a machine of your own (this handover).

## State

All code, tests, spec and docs are written, in this one wip commit. Nothing is half designed.

- Port `ports.TickerProtectionChecker` / `TickerAnswer{Reserved,Pool,Said}`; `TxSummary.TickerCheck/TickerReserved`.
- Adapter `internal/adapters/tickerlist` (+ tests); stand-in `test/tickerstand`; `[tickers] url` in config; wiring `cmd/spo/tickers.go`.
- Use cases `poolops/register_pool.go` (`checkTicker`) and `airgap/execute.go`; CLI `pool.go`, `poolsummary.go` (separate acknowledge question), `offline.go`, `deps.go`, `env.go`.
- Tests: unit tests in poolops/airgap/config; `cmd/spo/tickers_e2e_test.go`; offline test has a `[tickers]` section.
- Xhosts IF-540, IF-542, SEC-543, OUT-540, INV-541; 05c port note; register H6 updated and TIC-1 added; spo-toml, hosts, task-coverage, collaborate-with-a-peer.

## Next steps

1. Run the checks below and fix what fails.
2. Regenerate the CLI reference (the `pool register` Long help changed; not yet regenerated).
3. Remove this HANDOVER.md, commit as one `feat(spo): ...` commit.

## Decisions and traps

- Off by default, no built-in host (so no announce and no archtest host row).
- Response contract: `OK` (upstream) = free; `{"ticker","pool":null|"pool1..."}`; any other single printable line = "not confirmed free" (keeps upstream's refusal answers meaningful); pages, multi-line, oversize, non-200 = no answer.
- Re-registration is not asked when the chain's pool state shows the same ticker or metadata hash; otherwise asked. A resumed complete collection asks again at the final question; the same run does not ask to acknowledge twice.
- `offline execute` also asks (it already had a `Tickers` port); a reservation forces the question even with `--yes`.
- The field may not be named `Holder`: `archtest TestNoUseCaseNamesAHolder` (renamed to `Pool`).
- fakeTerm does not echo prompts into the output: the e2e test appends `term.asked`. `endpoint.Host` returns "this machine" for loopback: the test uses `url.Parse(...).Host`. The e2e needs `alice.publish()` for the metadata hash check.
- The shared Go build cache lost files mid-run once ("could not import bytes (open /root/.cache/go-build/...)"): that is the environment, not the code.

## Verification still owed

Passed before the `Holder`->`Pool` rename and two later test edits: go build (linux and darwin), go vet on touched packages, tests of poolops, airgap, tickerlist, cli, config; spec coverage 0 errors; linkcheck 0 broken. `specctl lint` not run (needs upstream checkout).

Owed after the rename:
- `go build ./...` (linux, darwin), `go vet` on touched packages, tests of poolops, airgap, tickerlist, cli, config
- `./internal/archtest/` with and without `-tags plainlayout` (last run failed only on TestNoUseCaseNamesAHolder, since fixed)
- `cmd/spo -run TestPoolRegistrationAsksTheTickerList` (never passed yet: the last runs failed on test mistakes, fixed since)
- `cmd/spo -run TestCLIReference -update-reference`
- `cmd/spo -run 'TestOfflineModeContactsNoHost|TestALightWorkspaceContactsOnlyTheHostsItNames|TestHostsSwitchedOff|TestTheGroupsOwnRelayReplacesTheMap|TestWirePoolCapabilitiesByMode|TestPoolRegistration|TestCLIReference|TestJourney0|TestJourneyPoolUpdate|TestPoolWitness'`
