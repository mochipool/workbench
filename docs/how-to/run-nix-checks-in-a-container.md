# Run the Nix checks in a container

`nix flake check` builds and tests this repository: the `spo` checks, the workbench tests, the spec corpus and the version manifest. To run it without building anything on the machine itself, use the script. It needs Docker or Podman, and network access to GitHub, to `cache.nixos.org` and to `cache.iog.io` (the flake names the IOG cache; `--accept-flake-config` is passed).

```sh
tools/flake-check-container.sh
tools/flake-check-container.sh --print-build-logs   # arguments go to nix flake check
```

The repository is mounted read-only and copied inside the container, without `.git`, `.jj` and the `result` links, so what is checked is the working copy as it stands. `/nix` is kept in the volume `workbench-nix-store` between runs; remove it with `docker volume rm workbench-nix-store`. Expect many gigabytes there: the parity check brings in the whole Cardano toolchain.

Settings, by environment variable: `CONTAINER_ENGINE`, `NIX_IMAGE` (default `docker.io/nixos/nix:2.34.6`), `NIX_STORE_VOLUME` (empty for no volume), `CONTAINER_ARGS` (more arguments for `run`, for example `--network=host` when the proxy listens on `127.0.0.1`). The proxy variables of your shell are passed on.

## What the container changes

* Nix in the `nixos/nix` image builds **without its sandbox** unless the container is given more privileges. A check that would fail only inside the sandbox (a test that reaches the network or writes outside `$TMPDIR`) passes here. For the sandboxed result, add `CONTAINER_ARGS=--privileged` and pass `--option sandbox true`.
* The pseudo-terminal tests of the TUI (`TestPTY...`) skip where there is no `/dev/ptmx`; the log says `no pseudo-terminal`.
* The checks of another system (aarch64, darwin) are not run: `nix flake check` evaluates them and builds only the container's own.

## One check only

```sh
docker run --rm -v "$PWD":/src:ro -v workbench-nix-store:/nix docker.io/nixos/nix:2.34.6 \
  sh -c 'cp -r /src /work && nix --extra-experimental-features "nix-command flakes" build --accept-flake-config -L path:/work#checks.x86_64-linux.spo-tests'
```

The checks are `spo-tests`, `spo-node-keys`, `spo-cross`, `spo-parity`, `spo-tagged-no-binary`, `spo-spec-coverage`, `spec-lint` and those of the workbench; `flake.nix` lists them under `checks`.

## State

**This script has not been run end to end.** It was written where the container daemon was not running; only its argument handling was exercised, with a stand-in engine, and the image tag was not pulled. Two things also wait for a first real run:

* `flake.lock`'s `nixpkgs-go` entry was edited by hand to a revision that carries Go 1.27.4 and has never been built by Nix. A hash mismatch on that input is fixed with `nix flake update nixpkgs-go`.
* `vendorHash` in `tools/spo.nix` was checked against `go mod vendor` and `nix hash path` of the current `go.mod` (2026-12-22, Go 1.27.5), not by a build of the derivation.

After a successful run, delete this section and say so in [the handoff](../development/handoff.md).
