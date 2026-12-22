## Task

Verbatim brief:

> Read /home/user/ws/WORKER.md first and follow it. Your name: `catalyst`. Workspace: /home/user/ws/catalyst. Spec id block: 560-579. Register prefix: CAT.
>
> Project: `spo`, a single-binary Cardano stake-pool-operator tool in Go (spo/). Task (GitHub issue #77, item 8): the Catalyst voting power query of the upstream scripts (gitmachtl/scripts; read the spec corpus under spec/ for the Catalyst script's requirements — spec/README.md explains the corpus; never re-derive upstream behaviour without updating it; also `spo/internal/domain/catalyst` and docs/development/task-coverage.md, which marks this "not built") is not built. Build it: a command (follow the existing Catalyst command naming) that shows, for a stake key or a registration of this workspace, the voting power the Catalyst service reports and the delegation it holds. Treat the third party the way this project does (docs/reference/hosts.md, spec/extensions/Xhosts.md): the host is the operator's setting with "off" accepted, listed in hosts.md, `TestEveryBuiltInHostIsKnown` passing, announced when contacted, never contacted in offline mode; note that Blockfrost is sunset and must not be used anywhere — if upstream used it for this, say so and use what upstream's current release uses or the operator's chain provider (Koios / Ogmios through the existing ports) if the data can be derived from chain data instead (registration metadata label 61284 plus stake at the snapshot): prefer chain data from the operator's own provider over a new third-party host when it gives a truthful answer, and say exactly what the number means (reported by whom, at which snapshot). Hostile input: bounded response size, strict parsing, timeouts, no cross-host redirects, sanitised text. Hexagonal: port, adapter, stand-in for tests, wired in cmd/spo. Do not touch `adapters/cli/party*.go`, `app/multisig`, `app/mail`, `domain/party`, `domain/mail`. Tests: unit, adapter against the stand-in, an end-to-end test in cmd/spo, offline test still passing. Update task-coverage.md (the row becomes done or partly, honestly), the reference, spo-toml.md and hosts.md.

Later instruction from the coordinator: every worker moves to a machine of its own; hand over with this file.

## State

Everything is written, in the one wip commit on top of the base (`jj log`). No containers or images were used.

- `spo catalyst status (<voting-key> | --stake NAME | --registration NAME)`: port `ports/catalyststatus.go`, adapter `adapters/catalystapi`, use case `app/catalyst/status.go`, CLI `adapters/cli/catalyststatus.go`, wiring `cmd/spo/catalyst.go`, `[catalyst] url` / `"off"` (config, presets for mainnet and preprod).
- Spec `spec/extensions/Xcatalyst.md` (ids 560-570), port note in 09a, seven 09a waivers removed, Xcatalyst added to `implemented`.
- Docs: hosts.md, spo-toml.md, task-coverage.md (row "partly": never run against the service).
- Tests: adapter, use case, config, `cmd/spo/catalyst_status_e2e_test.go`, offline walk extended.

Passed on an earlier state of the code: `go build ./...`, darwin/arm64 build, vet of touched packages, archtest with and without `plainlayout`, tests of `app/catalyst`, `adapters/cli`, `ports`; specctl coverage (3280 requirements, 0 errors); linkcheck (0 broken). `go build ./...` also passed on the final code.

That run failed in three places, all fixed afterwards and NOT re-run:
1. `adapters/catalystapi` TestRefusesAHostileAnswer: partial struct returned with an error (now returns a zero value).
2. `adapters/config` TestPresetsMatchTheSpec: expected presets lacked CatalystURL (added, plus TestTheCatalystSection, never run).
3. `cmd/spo` TestCatalystStatusAgainstAStandIn: host was announced as "this machine" (now url.Host) and the registration name printed as `name/vote-registration.cbor` (now `name.vote-registration.cbor`). The test stopped at its first assertion, so what follows it is unproven, including the expected request count of 6.

The other named cmd/spo tests were in that same run; the output showed only the status test failing.

## Next steps

1. Run the checks under "Verification still owed" and fix what fails.
2. `docs/reference/spo-cli.md`: the `-run TestCLIReference -update-reference` run reported ok, but `jj diff --stat` showed `docs/reference` with no spo-cli.md change at that time (stat taken before the run). Check with `jj diff` that `catalyst status` is in it; regenerate if not (the plain TestCLIReference run tells).
3. Squash or reword the wip commit to e.g. `feat(cli): spo catalyst status reports what the Catalyst service holds` with the trailer.
4. Remove this HANDOVER.md and report.

## Decisions and traps

- Upstream has no Blockfrost here. Upstream master (b84a552, 2026-10-28) still asks `api.projectcatalyst.io/api/v1` (testnet: `api.testnet.projectcatalyst.io`, preprod preset; preview has none).
- Chain data was not used: voting power is Catalyst's computation over its own snapshot, and the existing providers cannot find a stake key's label 61284 registration. So the output says the numbers are the service's and unverified.
- Both Catalyst hosts are refused by this environment's proxy: nothing was checked against the real service. The JSON shape is from upstream's jq fields; `as_at`, `voting_group`, `delegations[]` are optional and from memory of the service, unconfirmed. Say so in the report.
- `endpoint.Host` returns "this machine" for loopback; do not use it for display.
- `NamedRef.String()` renders `name/kind`.
- spec id CAT register rows: none added.

## Verification still owed

```
gofmt -l cmd internal
go vet ./internal/adapters/catalystapi ./internal/adapters/config ./internal/adapters/cli ./cmd/spo
go test -count=1 ./internal/adapters/catalystapi/ ./internal/app/catalyst/ ./internal/adapters/config/ ./internal/adapters/cli/ ./internal/ports/
go test -count=1 ./internal/archtest/ ; go test -count=1 -tags plainlayout ./internal/archtest/
go test -count=1 -timeout 40m ./cmd/spo -run 'TestCatalystStatusAgainstAStandIn|TestCatalystRegistrationThroughCommands|TestOfflineModeContactsNoHost|TestHostsSwitchedOff|TestALightWorkspaceContactsOnlyTheHostsItNames|TestCLIReference|TestTheTunnelsDefaultHostIsOnThePage|TestCatalystQRCodeThroughCommands'
GOOS=darwin GOARCH=arm64 go build ./...
python3 spec/tools/specctl.py index && python3 spec/tools/specctl.py coverage --tests spo --config spo/spec-coverage.toml
python3 spec/tools/linkcheck.py
```
