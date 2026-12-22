status: final
88a45d32338a2af9f4a64b644356604b6bc2e772

cip100: done

Branch `claude/w-cip100`; code tip 88a45d3 (contains 77a1ecce), then one commit with only this file. HANDOVER.md is deleted. go.mod and go.sum are unchanged.

Done
- `internal/adapters/cip100`: own strict JSON reader, the JSON-LD subset these documents use, URDNA2015, and the witness algorithms ed25519, CIP-0008 and CIP-0030. It contacts nothing: linked CIP contexts are read from built-in copies pinned by SHA-256. What it cannot canonicalise is "not verified".
- Used by drep register/status, committee resign, vote create, action create. The output shows each author's key, whether the signature verifies, the name as a claim, and the parts no signature covers.
- Spec Xanchor (520-529 used, 530-539 free), register CIP-1 to CIP-4, task-coverage, reference, new how-to `vote-on-governance-actions.md`, fuzzing.md.

Changed since the handover
- The heaviest real document (three cost models) needed 26.2 of 32 MiB of work. The name table was copied at each step of a list; it no longer is where only one order exists. That document now needs 1.4 million units, so the bound stays at 32 MiB instead of the planned 128. Regression test `TestThreeCostModelsFitTheBound`; a long list of equal values is a new hostile case.
- archtest: github.com, raw.githubusercontent.com and www.w3.org are in a new list `namedNeverContacted` (identifiers, not addresses). A file that names one fails the test if it imports net, net/*, os/exec or syscall. A paragraph in hosts.md says so. PLEASE LOOK AT THIS: it is a new exception list in archtest. The import check is per file, not per package.
- Eight older `action create` calls in CLI tests now pass `--anchor-unverified` (the new policy). One e2e case used an http:// own anchor, which spo rightly refuses; it now tests an unsigned document at the anchor on chain.

Tests, on 88a45d3
- `go test -count=1 -timeout 150m ./...`: 136 packages passed, 0 failed (cmd/spo 196 s).
- gofmt clean; build linux and darwin/arm64, vet: ok. archtest with plainlayout, releasetags with the release tags: ok. Spec coverage 0 errors, linkcheck 0 broken.
- Corpus test (opt-in, SPO_CIP100_CORPUS; skipped in the full suite), run before the last merge, canonicaliser unchanged since: 148 documents of the CIPs and Intersect repositories. All 142 it can canonicalise match the hashes of jsonld.js/rdf-canonize; 116 verified; all 14 wallet signatures valid; 6 link to a context that is not built in.
- Fuzzing, no crasher: FuzzVerifyAnchor 60 s, 930k execs; FuzzCanonicalBody 40 s, 624k execs. Both with `-fuzzminimizetime 10x`.

Decisions
- Own implementation, not piprate/json-gold: that is a whole JSON-LD processor with a remote loader and an unbounded permutation step.
- The operator's own anchor must verify, or `--anchor-unverified`. NEW for operators: this also holds offline, and for `action create` and `vote create`, which did not ask before. `drep register` takes an unsigned document (CIP-119 has no authors).
- `vote create NAME ID DECISION` refuses when the action's document is not verified; `all` shows the result and asks. `drep status --anchor-unverified` stays as a deprecated flag without effect.

Limits
- Verified against the published vectors and the hashes of the two libraries cardano-signer uses, not against a live run of cardano-signer or a live anchor download.
- Published CIP contexts can change under the same link; such documents then fail closed until the copies are renewed (CIP-3 on names and CIP-4 on this are in the register).

For the owner
- CIP-2: documents that link to Intersect's contexts (intersectmbo.github.io/governance-actions) are "not verified", because that repository states no licence and its contexts are not built in. Three anchor documents from the same repository ARE in testdata/anchors: decide on both together.

Outside my scope
- `tools/fuzz.sh`: Go spends up to 60 s minimising one input, so a 1-minute run of a target with large seeds tests almost nothing (131 execs here). Passing `-fuzzminimizetime` would fix it; I only noted it in fuzzing.md.

Settles: issue #77 item 5.
