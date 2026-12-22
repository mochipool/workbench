#!/usr/bin/env bash
# Build the release artifacts of spo, reproducibly: the same commit and the same
# Go version give the same bytes, on any machine and in any directory.
#
#   tools/build-release.sh [--verify] [OUTDIR]      (default OUTDIR: dist)
#
# Environment: VERSION (default: the version of tools/spo.nix), COMMIT (default:
# the commit of the checkout, "-dirty" when it has changes), GO (default: go),
# TARGETS (default: the four below).
#
# --verify builds everything a second time into another directory and fails
# unless the checksums are the same.
#
# It needs no network once the Go modules are in the module cache, and no C
# compiler: every build has CGO_ENABLED=0. The linux binaries are static; a
# darwin binary links the system's libSystem, which macOS does not let a program
# avoid.
set -euo pipefail

verify=0
if [ "${1:-}" = "--verify" ]; then
	verify=1
	shift
fi
root=$(cd "$(dirname "$0")/.." && pwd)
mkdir -p "${1:-$root/dist}"
out=$(cd "${1:-$root/dist}" && pwd)
go=${GO:-go}
targets=${TARGETS:-"linux/amd64 linux/arm64 darwin/amd64 darwin/arm64"}

version=${VERSION:-$(sed -n 's/^ *version = "\([^"]*\)";$/\1/p' "$root/tools/spo.nix" | head -n 1)}
commit=${COMMIT:-}
if [ -z "$commit" ]; then
	if git -C "$root" rev-parse --verify -q HEAD >/dev/null 2>&1 && [ ! -d "$root/.jj" ]; then
		commit=$(git -C "$root" rev-parse HEAD)
		[ -z "$(git -C "$root" status --porcelain)" ] || commit="$commit-dirty"
	elif command -v jj >/dev/null 2>&1; then
		# the working copy of jj is a commit; an empty one stands on its parent
		commit=$(cd "$root" && jj log --no-graph -r 'latest(::@ ~ empty())' -T commit_id)
		[ -n "$(cd "$root" && jj log --no-graph -r '@ ~ empty()' -T commit_id)" ] && commit="$commit-dirty"
	else
		commit=unknown
	fi
fi
case "$version$commit" in
*[!A-Za-z0-9._+-]*)
	echo "build-release: VERSION and COMMIT may hold only letters, digits and . _ + -" >&2
	exit 1
	;;
esac
tags=$(cat "$root/spo/release-tags.txt")

# Nothing of the caller's environment may change what is built.
export CGO_ENABLED=0 GOFLAGS=-mod=readonly GOEXPERIMENT= GOWORK=off GOTOOLCHAIN=local
export GOAMD64=v1 GOARM64=v8.0 GOFIPS140=off

build() { # build OUTDIR
	local dir=$1 target os arch
	rm -f "$dir"/spo-* "$dir/SHA256SUMS"
	for target in $targets; do
		os=${target%/*} arch=${target#*/}
		echo "build spo $version $os/$arch" >&2
		(cd "$root/spo" && GOOS=$os GOARCH=$arch "$go" build -trimpath -buildvcs=false -tags "$tags" \
			-ldflags "-s -w -buildid= -X main.version=$version -X main.commit=$commit" \
			-o "$dir/spo-$version-$os-$arch" ./cmd/spo)
		# The block producer's start-up helper is a program of its own, on
		# purpose (ADR 0011 decision 2). It delivers on Linux only.
		if [ "$os" = linux ]; then
			echo "build spo-node-keys $version $os/$arch" >&2
			(cd "$root/spo" && GOOS=$os GOARCH=$arch "$go" build -trimpath -buildvcs=false \
				-ldflags "-s -w -buildid=" -o "$dir/spo-node-keys-$version-$os-$arch" ./cmd/spo-node-keys)
		fi
	done
	(
		cd "$dir"
		if command -v sha256sum >/dev/null 2>&1; then
			LC_ALL=C sha256sum spo-* >SHA256SUMS
		else
			LC_ALL=C shasum -a 256 spo-* >SHA256SUMS
		fi
	)
}

build "$out"
if [ "$verify" = 1 ]; then
	again=$(mktemp -d)
	trap 'rm -rf "$again"' EXIT
	build "$again"
	if ! diff "$out/SHA256SUMS" "$again/SHA256SUMS"; then
		echo "build-release: two builds of the same source differ" >&2
		exit 1
	fi
	echo "build-release: two builds gave the same bytes" >&2
fi
cat "$out/SHA256SUMS"
