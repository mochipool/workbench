status: final
bc79370

jmin: done. Branch claude/w-jmin; the tree of bc79370 contains 77a1ecce (merged tip 0ae65ae).

Items (issue #62 / T-20..T-26): state, commit
- T-20 finish command in the inbox entry, T-21 bound wallet offered for a wallet proof, T-22 empty passphrase in words, T-24 sender by peer name: closed, 03e0aec
- T-23 `lost` output shown from the top in the TUI: closed, 6f5daa8
- T-25 outbox remove: settled already, d7e9ede
- T-26 copying the store attach line: carried (it goes to another computer)
- J3-1: N approvals take N+1 prompts (39543de); one prompt per command beside a session is kept by design
- J8-1: settled by --parameters FILE, e1d3d9d
- Loopback relay printed as plain words; walk findings (command names instead of 01_workOffline.sh, amount unit, activity wording, stale "nothing is signed" line, wrong validity warning): 03e0aec

Tests on bc79370: full suite 141 packages ok, none failed (about 5 min). plainlayout archtest ok, releasetags ok,
build + darwin/arm64 + vet ok, gofmt clean, spec coverage 0 errors, links 0 broken. go.mod/go.sum not changed by me.
Merge conflicts: spec/extensions/Xcustody.md (kept both ids), spec/domain/use-cases.md (regenerated).

Decisions
- T-23 limited to `lost`: the broader rule scrolled the guided import's result out of view (TestPTYGuidedImport).
  SPO-Xmail-OUT-882 reworded to match.
- Activity wording changed ("refusal to sign from bob", "invitation from ..."); tests updated.

Not done
- By-hand CLI walk of journeys 06-10 after the fixes (only the journey tests ran).
- Tutorials and how-tos not re-read line by line for changed output.

Outside my scope, ranked
1. spo/internal/adapters/cli/poolwitness.go:159 tells a shared-wallet member "Send it back to the pool operator."
   Wanted: "Send it back to whoever sent you the file" unless the file is a pool registration.
2. TUI: a failed offline session start shows a long unwrapped "needs:" list (seen only in an unbundled test binary).
3. adapters/cli/finish.go (mine): an expired but complete collection still shows the finish line; filter by current slot.
