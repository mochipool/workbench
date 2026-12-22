## Task
Coordinator's brief, verbatim:

> Read /home/user/ws/WORKER.md first and follow it. Your name: `tokens`. Workspace: /home/user/ws/tokens. Spec id block: 500-519. Register prefix: TOK.
>
> Project: `spo`, a single-binary Cardano stake-pool-operator tool in Go (spo/). Task (GitHub issue #77, item 1): token tickers and decimals are not shown when money is confirmed. Wherever the operator is asked to confirm a transaction that moves native tokens (`wallet send-assets`, mint, burn, the BEFORE YOU SIGN / review blocks for peers, `tx witness show`, the TUI forms that wrap them), show for each token: policy id and asset name always (these are the truth), and — only when the token registry lookup is switched on (`[registry] url`, which accepts "off"; see docs/reference/hosts.md and the existing registry adapter, adapters/cli/assetmeta.go and friends) — the ticker and the amount scaled by the registered decimals, clearly marked as "says the registry" because registry data is an unauthenticated third party's claim. Hostile input rules: a ticker or name from the registry is bounded in length, stripped of control and bidi characters, never allowed to imitate "ADA"/"lovelace" without a visible mark, and can never replace the raw quantity (show both). A registry that is off, down or slow must not block or fail the command: show raw units and say why. Decimals outside 0..19 are refused. Do not touch files `adapters/cli/party*.go`, `app/multisig`, `app/mail`, `domain/party`, `domain/mail` (another worker is merging there): if the peer review block needs the new display, add it through a small function in your own file and report the one-line call that the owner of party_alerts.go must add. Do not move the store transaction of assetmeta.go (another worker, `arch69`, is doing that): keep your edits in that file minimal and say what you changed. Tests: unit tests for scaling and sanitising (table tests including hostile strings), an end-to-end test in cmd/spo with the registry stand-in showing the confirmation text with registry on, off and failing. Update docs/development/task-coverage.md (the row for this gap) and the relevant reference pages.

Later instruction: hand over to a machine of its own (this file).

## State
Everything is in the single wip commit on top of 7bad7998.

Done: `domain/tokenmeta/display.go` (CleanLabel, ADA-imitation mark, Scale, DisplayClaim); `app/registry/display.go` (DescribeTokens: 5 s budget, 32 assets, stops at first transport error, unverified entry not used); `adapters/cli/tokendisplay.go` (registry carried in the context set in `envflow.go` withEnv; lines and notes; `printReviewTokens`); wired into wallet send, send-assets, mint/burn (new `ports.TxSummary.Minted`, `assets.Result.Minted`), stake/gov/pool summaries, txview (pool witness sign, tx witness show/status/send), offline execute. Spec `spec/extensions/Xtokens.md` (ids SEC-500, SEC-501, INV-502, OUT-503, OUT-504), added to `spo/spec-coverage.toml`. Docs: spo-cli.md, spo-toml.md, hosts.md, task-coverage.md. assetmeta.go: NOT touched.

Passed: `go build ./...`; vet of cli, tokenmeta, app/registry (before the test files of cli and cmd were added); tests of domain/tokenmeta and app/registry.

Half done:
- `spo/cmd/spo/tokens_e2e_test.go`: never passed as a whole. Run 1: the mint/burn/send loop with the registry on had no failures shown after the transport fix; the "down" case failed only because it used 127.0.0.1:1, which IS `koiosLoopback` (now changed to :2). The last part (queued mint, `offline execute` answered "n") was added after and has never run. `offline_e2e_test.go` got a `koiosStandIn.assets` field for it.
- `spo/internal/adapters/cli/tokendisplay_test.go`: written, never compiled or run.

Not done: peer review wiring (party files are another worker's).

## Next steps
1. `go test ./cmd/spo -run TestConfirmationsShowWhat`, then `go test ./internal/adapters/cli`; fix what fails.
2. Run the verification below.
3. Report to the coordinator the one-line calls for the owner of `adapters/cli/party_review.go` (not party_alerts.go): in the approve path (`reviewAndApprove`), after the `printReview(&shown, rv, full)` folded check: `printReviewTokens(ctx, &shown, rv)`; in the review/show path, after `printReviewSections(a.d.Out, rv, f.full)`: `printReviewTokens(ctx, a.d.Out, rv)`. ctx already carries the registry (both run through withEnv). The summary block must stay last before the question. task-coverage.md says peer review still shows raw units: update it, and Xtokens OUT-504, once wired.
4. Commit with a proper message.

## Decisions and traps
- Labels: controls/bidi/invisible removed and said so; non-ASCII printable escaped as \u{hex}, so homoglyphs cannot pass; "!! NOT ADA" also for confusables, spaced letters, tADA and the ada sign.
- Entries failing `Entry.Verify()` are not used.
- A burned token is in no output, hence `TxSummary.Minted`.
- `offline execute --yes` does not call the confirmer, so it prints no token block (by design of the existing code).
- E2E: `koiosStandIn.install` replaces http.DefaultTransport and errors on other hosts; the test wraps it so loopback registry stand-ins use the real transport. `send-assets` selector `p.tok` does not resolve here; use policy+namehex (the subject).
- `For:` text of the registry HostUse in cmd/spo/registry.go changed; check the hosts test.
- No register rows (TOK-) added; no go.mod change.
- TUI forms wrap the CLI commands, so they need no change (not separately tested).

## Verification still owed
gofmt -l; go build ./... (also GOOS=darwin GOARCH=arm64); go vet on cli, cmd/spo, ports, app/assets, app/registry, tokenmeta; archtest with and without `-tags plainlayout`; tests of adapters/cli, app/assets, app/registry, domain/tokenmeta, ports; cmd/spo: TestConfirmationsShowWhat, TestMintQueuedOffline*, TestAssetMeta*, TestSendWithMessage*, hosts e2e tests, TestCLIReference; `python3 spec/tools/specctl.py index` and `coverage --tests spo --config spo/spec-coverage.toml`; `python3 spec/tools/linkcheck.py`.
