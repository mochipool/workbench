#!/bin/sh
# Run `nix flake check` of this repository in a throw-away container, so that
# nothing is built or installed on the machine itself (issue #27).
#
#   tools/flake-check-container.sh                  # every check
#   tools/flake-check-container.sh --print-build-logs
#
# CONTAINER_ENGINE  docker or podman (default: the first one found)
# NIX_IMAGE         the image (default: docker.io/nixos/nix:2.34.6)
# NIX_STORE_VOLUME  the volume that keeps /nix between runs (default:
#                   workbench-nix-store; empty: no volume, everything is fetched
#                   again)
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

# The proxy and CA of this machine, when it has one.
env_args=""
for v in http_proxy https_proxy no_proxy HTTP_PROXY HTTPS_PROXY NO_PROXY; do
  eval "val=\${$v:-}"
  [ -n "$val" ] && env_args="$env_args -e $v"
done

# shellcheck disable=SC2086 # env_args and CONTAINER_ARGS are lists of words
exec "$engine" run --rm \
  -v "$repo":/src:ro \
  ${volume:+-v "$volume":/nix} \
  $env_args \
  ${CONTAINER_ARGS:-} \
  "$image" \
  sh -euc '
    mkdir /work
    tar -C /src --exclude=./.git --exclude=./.jj --exclude="./result*" -cf - . | tar -C /work -xf -
    exec nix --extra-experimental-features "nix-command flakes" \
      flake check --accept-flake-config --option lazy-trees false "path:/work" "$@"
  ' flake-check "$@"
