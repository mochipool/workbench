# Run the Nix checks in a container

`nix flake check` builds and tests this repository: the `spo` checks, the workbench tests, the spec corpus and the version manifest. To run it without building anything on the machine itself, use the script. It needs Docker or Podman, and network access to GitHub, to `cache.nixos.org` and to `cache.iog.io` (the flake names the IOG cache; `--accept-flake-config` is passed).

```sh
tools/flake-check-container.sh
tools/flake-check-container.sh --print-build-logs   # arguments go to nix flake check
```

The repository is mounted read-only and copied inside the container, without `.git`, `.jj` and the `result` links, so what is checked is the working copy as it stands. `/nix` is kept in the volume `workbench-nix-store` between runs; remove it with `docker volume rm workbench-nix-store`. Expect many gigabytes there: the parity check brings in the whole Cardano toolchain.

Settings, by environment variable: `CONTAINER_ENGINE`, `NIX_IMAGE` (default `docker.io/nixos/nix:2.34.6`), `NIX_STORE_VOLUME` (empty for no volume), `FLAKE_CHECKS` (see below), `CONTAINER_ARGS` (more arguments for `run`, for example `--network=host` when the proxy listens on `127.0.0.1`). The proxy variables of your shell are passed on. So is a CA bundle named by `NIX_SSL_CERT_FILE` or `SSL_CERT_FILE` (an intercepting proxy): it is mounted into the container.

When Docker Hub refuses the pull with `429 Too Many Requests`, the same official image is at `NIX_IMAGE=mirror.gcr.io/nixos/nix:2.34.6`.

## What the container changes

* Nix in the `nixos/nix` image builds **without its sandbox** unless the container is given more privileges. A check that would fail only inside the sandbox (a test that reaches the network or writes outside `$TMPDIR`) passes here. For the sandboxed result, add `CONTAINER_ARGS=--privileged` and pass `--option sandbox true`.
* The pseudo-terminal tests of the TUI (`TestPTY...`) skip where there is no `/dev/ptmx`; the log says `no pseudo-terminal`.
* The checks of another system (aarch64, darwin) are not run: `nix flake check` evaluates them and builds only the container's own.

## Some checks only, and without `cache.iog.io`

```sh
FLAKE_CHECKS="version-manifest spo-compat workbench-tests spec-lint spo-spec-coverage readme-sync" \
  tools/flake-check-container.sh -L
```

`FLAKE_CHECKS` builds the named checks of the container's system with `nix build`, without `--accept-flake-config`, so only `cache.nixos.org` and GitHub are needed; further arguments go to `nix build`. The six above are the lightweight ones. `spo-tests` (the whole Go suite) and `spo-cross` need no other cache either. `spo-parity` and `spo-tagged-no-binary` need the Cardano toolchain: do not name them without `cache.iog.io`, or Nix compiles GHC and `cardano-node`. The same holds for the whole check. `flake.nix` lists the checks under `checks`.

## After a change to the Go dependencies

`vendorHash` in `tools/spo.nix` is the hash of the module cache (`proxyVendor = true`), and follows `spo/go.mod` and `spo/go.sum`. This command, run from the repository root with Nix installed, recomputes it: it puts in a wrong hash, takes the right one from Nix's complaint and writes it back.

```sh
sed -i 's|vendorHash = ".*";|vendorHash = "";|' tools/spo.nix && h=$(nix --extra-experimental-features 'nix-command flakes' build --no-link .#checks.x86_64-linux.spo-tests.goModules 2>&1 | sed -n 's/.*got: *//p') && sed -i "s|vendorHash = \"\";|vendorHash = \"$h\";|" tools/spo.nix && grep 'vendorHash = ' tools/spo.nix
```

Do not skip the first step: with the old hash still there, Nix takes the old module cache from its store and reports nothing.
