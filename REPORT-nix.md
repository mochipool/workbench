status: interim
commit: af56db1 (merge of feature tip b1f3d66)

nix: tools/spo.nix now uses `proxyVendor = true`. vendorHash is now
sha256-DVuzboXZyeBuM0PaKHWAblkSdEXg8cWg6Vlzd5w8zls= (the module cache, NOT `go mod vendor`).
When merging go.mod/go.sum changes, do not put a `go mod vendor` hash there.
Recompute command: docs/how-to/run-nix-checks-in-a-container.md, "After a change to the Go dependencies".
The parameters.go item of my first message is fixed on the tip already.

Passed so far: six lightweight checks (sandbox and container), flake metadata/show, installCheck and
the archtests in the sandbox. Running now on af56db1: full spo-tests, spo-cross.
