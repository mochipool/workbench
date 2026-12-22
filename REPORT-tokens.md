status: final
commit: 2d43e5b

tokens: done (one wiring left in a file outside my scope)
Branch claude/w-tokens, code tip 2d43e5b (merged with feature tip de3d4a3). Settles #77 item 1, except the peer review block.

Done: ticker/decimals "says the registry" beside policy id, asset name and raw quantity in wallet send/send-assets, mint/burn, stake/gov/pool summaries, pool witness sign, tx witness show/status/send, offline execute. spec/extensions/Xtokens.md (SEC-500, SEC-501, INV-502, OUT-503, OUT-504). Docs updated. No go.mod change, no register rows. assetmeta.go untouched.

NOT done: peer review still shows raw units. Owner of adapters/cli/party_review.go (not party_alerts.go) adds:
  - reviewAndApprove, after the folded check on printReview(&shown, rv, full) (line 743): printReviewTokens(ctx, &shown, rv)
  - review/show path, after printReviewSections(a.d.Out, rv, f.full) (line 555): printReviewTokens(ctx, a.d.Out, rv)
  The summary block must stay last before the question. Then update task-coverage.md and Xtokens OUT-504.

Tests: full suite 135 packages ok, 0 failed (22 without tests), started on the merge commit; the domain import fix was made while it ran, so after it I re-ran adapters/cli, app/registry, tokenmeta, archtest (both tags), the token/CLI reference/mint/asset-meta e2e tests, vet and builds: all pass. gofmt clean, go build linux + darwin/arm64, go vet ./..., releasetags pass, spec coverage 0 errors, linkcheck 0 broken.

Fixed on the way: mint/burn --yes summary lacked the "mints"/"burns" line (result never carried Minted); domain/tokenmeta imported platform/textsafe (now a local rule, with a test keeping it equal).
Merge: hosts.md and txwitness.go conflicts, both sides kept.
Decisions: controls/bidi/invisible removed and said so; non-ASCII escaped as \u{hex}; "!! NOT ADA" also for confusables; unverified registry entries not used; 5 s budget, 32 assets.
Limits: offline execute --yes prints no token block (it never calls the confirmer). TUI forms wrap the CLI, not separately tested. Only a registry stand-in was used, never the real registry.
