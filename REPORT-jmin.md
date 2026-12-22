status: final
2615d87

jmin: follow-up done. Branch claude/w-jmin, newest feature tip merged (no conflicts).

The three findings, fix in 9177dc2, each with a test
1. A signed witness file: "Send it back to the pool operator." only for a pool registration, otherwise
   "Send it back to whoever sent you the file." (poolwitness.go: the one message line; helper in finish.go). SPO-Xparty-OUT-889
2. TUI: an error keeps one row per line, list items wrap under themselves. SPO-Xmail-OUT-890
3. A complete collection past its end shows no finish line (slot time against the clock). SPO-Xmail-OUT-889
   Limit: a mode that cannot tell the time of a slot (no genesis) still shows the line.

Tests on 2615d87: full suite 140 packages ok, 1 failed: internal/adapters/tailcat/stream
TestTwoDialersWithOneNodeKey (lifecycle_test.go:149, "dial: context deadline exceeded"). Rerun of that package
with -count=3: passed. I did not change that package; it looks flaky.
plainlayout archtest ok, releasetags ok, build + darwin/arm64 + vet ok, gofmt clean, spec coverage 0 errors,
links 0 broken. go.mod/go.sum not changed by me.
