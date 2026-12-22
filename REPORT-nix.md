status: final
commit: 672c13f (merge of feature tip 0ee88b14)

nix: done. vendorHash = sha256-wsVEwErd9iTI79wUfh6JvnlPbqZyVoyqYLoCFl3WQgI= (proxyVendor = true).
The feature tip 4092e89 already carries it, with the same go.mod/go.sum.

Nix 2.34.6, x86_64-linux, sandbox on, sandbox-fallback off.

On 672c13f:
- pass: modules derivation (builds with the hash)
- pass: spo-tests, including installCheck (149 packages ok)
- pass: spo-cross
- pass: version-manifest, spo-compat, workbench-tests, spo-spec-coverage, readme-sync
- FAIL: spec-lint (duplicate SPO-Xobjstore-IF-701); fixed on the feature branch since
- pass: linkcheck (0 broken)

On a clean export of feature tip 4092e89:
- pass: all six lightweight checks, spec-lint included (0 errors)
- not run there: spo-tests, spo-cross

Not run (cache.iog.io refused): spo-parity, spo-tagged-no-binary, .#spo, dev shells, the whole
flake check; nothing built on aarch64 or darwin. The container script was not re-run on this tip.
For the pull request: CI is the first run of the parts that need cache.iog.io, so a failure there
would not have been seen here. docs/development/handoff.md "What ran under Nix" has the commands;
its spec-lint row still says it fails and can be corrected.
