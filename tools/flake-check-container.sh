#!/bin/sh
# Run `nix flake check` of this repository in a throw-away container, so that
# nothing is built or installed on the machine itself (issue #27).
#
#   tools/flake-check-container.sh                  # every check
#   tools/flake-check-container.sh --print-build-logs
#   FLAKE_CHECKS="spo-tests spec-lint" tools/flake-check-container.sh -L
#
# FLAKE_CHECKS      build only these checks of the container's system, without
#                   the flake's extra cache (cache.iog.io); the arguments then
#                   go to nix build. The whole check needs that cache: without
#                   it Nix compiles GHC and cardano-node.
# CONTAINER_ENGINE  docker or podman (default: the first one found)
# NIX_IMAGE         the image (default: docker.io/nixos/nix:2.34.6)
# NIX_STORE_VOLUME  the volume that keeps /nix between runs (default:
#                   workbench-nix-store; empty: no volume, everything is fetched
#                   again)
# NIX_SSL_CERT_FILE or SSL_CERT_FILE: a CA bundle of this machine (behind an
#                   intercepting proxy); it is mounted and used by Nix
# CONTAINER_ARGS    more arguments for the engine's `run`, split at spaces, for
#                   example "--network=host" (a proxy on 127.0.0.1) or a mount of
#                   a CA bundle
#
# The repository is mounted read-only and copied inside, without .git, .jj and
# the result links, so the check sees the files of the working copy, uncommitted
# ones too. See docs/how-to/run-nix-checks-in-a-container.md.
set -eu

repo=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
engine=${CONTAINER_ENGINE:-}
if [ -z "$engine" ]; then
  for e in docker podman; do
    if command -v "$e" >/dev/null 2>&1; then
      engine=$e
      break
    fi
  done
fi
if [ -z "$engine" ]; then
  echo "flake-check-container: neither docker nor podman is installed" >&2
  exit 2
fi
image=${NIX_IMAGE:-docker.io/nixos/nix:2.34.6}
volume=${NIX_STORE_VOLUME-workbench-nix-store}

checks=${FLAKE_CHECKS:-}
ca=${NIX_SSL_CERT_FILE:-${SSL_CERT_FILE:-}}
[ -f "$ca" ] || ca=""

# The proxy of this machine, when it has one.
env_args=""
for v in http_proxy https_proxy no_proxy HTTP_PROXY HTTPS_PROXY NO_PROXY; do
  eval "val=\${$v:-}"
  [ -n "$val" ] && env_args="$env_args -e $v"
done

# shellcheck disable=SC2086 # env_args and CONTAINER_ARGS are lists of words
exec "$engine" run --rm \
  -v "$repo":/src:ro \
  ${volume:+-v "$volume":/nix} \
  ${ca:+-v "$ca":/ca-bundle.crt:ro -e NIX_SSL_CERT_FILE=/ca-bundle.crt} \
  -e FLAKE_CHECKS="$checks" \
  $env_args \
  ${CONTAINER_ARGS:-} \
  "$image" \
  sh -euc '
    mkdir /work
    tar -C /src --exclude=./.git --exclude=./.jj --exclude="./result*" -cf - . | tar -C /work -xf -
    nixf() { nix --extra-experimental-features "nix-command flakes" "$@"; }
    if [ -z "$FLAKE_CHECKS" ]; then
      nixf flake check --accept-flake-config --option lazy-trees false "path:/work" "$@"
    else
      system=$(nixf eval --impure --raw --expr builtins.currentSystem)
      for c in $FLAKE_CHECKS; do
        echo "check $c"
        nixf build --no-link --option lazy-trees false "path:/work#checks.$system.$c" "$@"
      done
    fi
  ' flake-check "$@"
