#!/usr/bin/env bash
# Generate the Go code of spo/api (ADR 0018).
#
#   tools/gen-proto.sh           write it, and spo/api/generated.sha256
#   tools/gen-proto.sh --check   generate beside it and fail when it differs
#
# The compiler and both plugins are pinned here, the compiler by the hash of its
# release archive. The plugins are built outside the module, so that spo/go.mod
# does not name them. internal/archtest compares the hashes on every test run, with
# no compiler and no network; --check is for a change of this file and for CI.
set -euo pipefail

protoc=36.2
gen_go=v1.36.12     # google.golang.org/protobuf, the version in spo/go.mod
gen_go_grpc=v1.6.2  # google.golang.org/grpc/cmd/protoc-gen-go-grpc

case "$(uname -s)-$(uname -m)" in
Linux-x86_64) platform=linux-x86_64 sum=121f6c7afe1d4d0e3ea6aab9432038599250134cbf4474cb1167d2c7decd4278 ;;
Linux-aarch64) platform=linux-aarch_64 sum=8b8f18bd2b30346efbc698dd5a73dd7c805f3ef8380f6dfc95c768f3f1852f6a ;;
Darwin-*) platform=osx-universal_binary sum=83d0dc80672f53486f54299bca6177159f9cad1fd54d4d3143eeea53c4423e1b ;;
*) echo "no pinned protoc for $(uname -sm)" >&2; exit 2 ;;
esac
sha256() { if command -v sha256sum >/dev/null; then sha256sum "$@"; else shasum -a 256 "$@"; fi; }

root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/protoc" "$work/bin" "$work/out"

curl -fsSL -o "$work/protoc.zip" "https://github.com/protocolbuffers/protobuf/releases/download/v$protoc/protoc-$protoc-$platform.zip"
[ "$(sha256 "$work/protoc.zip" | cut -d' ' -f1)" = "$sum" ] || { echo "protoc $protoc has another hash than the pinned one" >&2; exit 1; }
unzip -q "$work/protoc.zip" -d "$work/protoc"
(
	cd "$work"
	GOFLAGS= GOBIN="$work/bin" go install "google.golang.org/protobuf/cmd/protoc-gen-go@$gen_go"
	GOFLAGS= GOBIN="$work/bin" go install "google.golang.org/grpc/cmd/protoc-gen-go-grpc@$gen_go_grpc"
)

module=github.com/mochipool/workbench/spo
api="$root/spo/api"
protos=$(cd "$api" && find spo -name '*.proto' | LC_ALL=C sort)
PATH="$work/bin:$PATH" "$work/protoc/bin/protoc" -I "$api" -I "$work/protoc/include" \
	--go_out="$work/out" --go_opt=module="$module" \
	--go-grpc_out="$work/out" --go-grpc_opt=module="$module" $protos

wire=internal/adapters/grpcwire
if [ "${1:-}" = --check ]; then
	(cd "$work/out" && find . -name '*.pb.go' | LC_ALL=C sort) >"$work/new"
	(cd "$root/spo" && find "./$wire" -name '*.pb.go' | LC_ALL=C sort) >"$work/old"
	diff -u "$work/old" "$work/new"
	while read -r f; do diff -u "$root/spo/$f" "$work/out/$f"; done <"$work/new"
	echo "the generated code is current"
	exit
fi
find "$root/spo/$wire" -name '*.pb.go' -delete 2>/dev/null || true
cp -R "$work/out/." "$root/spo/"
(
	cd "$root/spo"
	{ find api -name '*.proto'; find "$wire" -name '*.pb.go'; } | LC_ALL=C sort | while read -r f; do sha256 "$f"; done >api/generated.sha256
)
echo "wrote $(grep -c 'pb.go$' "$api/generated.sha256") files"
