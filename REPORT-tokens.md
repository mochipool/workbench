status: final
commit: c5b4272

tokens: done
Branch claude/w-tokens, code tip c5b4272, merged with feature tip e2b34f7. Settles #77 item 1, peer review included.

This round: printReviewTokens wired in adapters/cli/party_review.go (party review, and party approve after the fold check and before the summary block, which stays last). New e2e TestPeerReviewShowsWhatTheRegistrySaysOfAToken (raw units + "says the registry" in review and approve). chainFor stand-in gained the assets of its output and a loopback registry host. task-coverage.md, Xtokens OUT-504, spo-cli.md updated.
Merge: conflicts in task-coverage.md, spec-coverage.toml (Xanchor and Xtokens both), use-cases.md (generated).
Tests on this tree: full suite 138 packages ok, 0 failed; archtest plainlayout ok; releasetags ok; gofmt clean; go build linux + darwin/arm64; go vet ./...; spec coverage 0 errors; linkcheck 0 broken.
Limits: offline execute --yes prints no token block. TUI forms not separately tested. Only a registry stand-in was used, never the real registry.
