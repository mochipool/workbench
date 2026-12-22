status: final
commit: da3ff31

catalyst: done
Branch claude/w-catalyst (contains feature tip 48b2f55, so 77a1ecce; this report is one commit on top).

Done (issue #77 item 8): `spo catalyst status (<voting-key> | --stake NAME | --registration NAME)`
shows what the Catalyst service reports. Host is [catalyst] url / "off" (mainnet, preprod).
Spec spec/extensions/Xcatalyst.md (560-570). HANDOVER.md removed.

NOT verified: never run against the real Catalyst service (both hosts are refused by the build
proxy). JSON shape comes from upstream's jq fields; as_at, voting_group and delegations[] are
optional and from memory of the service. task-coverage.md says "partly".
Owner check, in a mainnet workspace: spo catalyst status --stake NAME

Tests on the final code tree:
- gofmt clean; go build, go vet ./..., darwin/arm64 build: pass
- full go test ./...: exit 0, 138 packages passed, no failures (opt-in real-service tests skip)
- archtest -tags plainlayout, releasetags: pass
- spec coverage 3302 requirements, 0 errors; linkcheck 741 links, 0 broken
- the three earlier failures (catalystapi, config, cmd/spo status e2e) pass

Merge conflicts: hosts.md (kept the catalyst row and the newer tailcat row), config_test.go
(kept both tests), use-cases.md (regenerated).
Second merge (48b2f55, ticker lookup): kept both sides in env.go, wiring.go, deps.go, config.go,
hosts_e2e_test.go, context_test.go, spo-toml.md and task-coverage.md; use-cases.md regenerated.
Decisions: upstream uses no Blockfrost here; it asks api.projectcatalyst.io, and so does spo.
Chain data was not used: voting power is Catalyst's own snapshot computation, and the existing
providers cannot find a stake key's label 61284 registration. Output says it is unverified.
No go.mod change. No register rows. History keeps the earlier "wip" commit (not rewritten).
