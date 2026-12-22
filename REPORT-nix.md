status: final
commit: 9b4edf7 (merge of feature tip 1b5feb4)

nix: done, with one failure that is on the feature branch
Branch claude/w-nix. Newer commits on the feature branch at report time: 55.

FAILS: check spec-lint. spec/extensions/Xobjstore.md defines SPO-Xobjstore-IF-701 twice (line 139 withdrawn,
line 185 the MinIO delete-marker rule). The second needs a new, never-used id. Not mine to number; not changed.

Nix 2.34.6, x86_64-linux, sandbox on, sandbox-fallback off:
- pass: spo-tests (145 packages ok, installCheck) on 9b4edf7's code
- pass: spo-cross (on the earlier merge of tip b1f3d66, not re-run since)
- pass: version-manifest, spo-compat, workbench-tests (52), spo-spec-coverage (0 errors), readme-sync
- pass: flake metadata and show; evaluation for aarch64-linux, aarch64-darwin (on an earlier merge)
- pass: tools/flake-check-container.sh (six checks on an earlier merge; readme-sync with --privileged and
  sandbox on), image mirror.gcr.io/nixos/nix:2.34.6 (Docker Hub answered 429)
- linkcheck: 0 broken
- NOT run (cache.iog.io refused): spo-parity, spo-tagged-no-binary, .#spo, dev shells, whole flake check;
  nothing on aarch64 or darwin was built. Owner commands: handoff.md "What ran under Nix".
- Go suite outside Nix, gofmt, vet: not run by me (I changed only Nix and docs).

Decisions / changes in tools/spo.nix:
- proxyVendor = true: the archtests walk every Go file and took vendor/ for our code.
- vendorHash = sha256-Sj0XPoHvmLTvn9MDQMVOqbvCOZOQ01EhG2+j4uNvId8= (module cache, not `go mod vendor`).
  Recompute: command in docs/how-to/run-nix-checks-in-a-container.md.
- spo-tests runs go test under bubblewrap where / is unmapped (mountfile refuses it).
- installCheck: no more `spo --help | grep -q` (SIGPIPE under pipefail).

Outside scope: platform/mountfile refuses any user namespace where / is owned by the overflow uid; a user of
such an environment would hit the same refusal as the sandbox did.
Issue #27 (run the checks in a container): settled for what needs no cache.iog.io; the whole check is still owed.
/nix/store is about 4 GB here. Waiting for your final tip to recompute vendorHash.
