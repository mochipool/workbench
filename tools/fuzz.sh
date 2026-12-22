#!/usr/bin/env bash
# Run the fuzz targets of spo/, one at a time.
#
#   tools/fuzz.sh [MINUTES] [PATTERN]
#
# MINUTES is the time per target (default 10); PATTERN is an extended regular
# expression matched against "package FuzzName". A crasher is written under the
# package's testdata/fuzz/ and stops nothing: the script runs the other targets,
# then exits 1. Commit the crasher with the fix, as a regression seed.
# GO, FUZZ_PARALLEL (default 1) and TMPDIR are taken from the environment.
# See docs/development/fuzzing.md.
set -uo pipefail
minutes=${1:-10}
pattern=${2:-.}
go=${GO:-go}
cd "$(dirname "$0")/../spo" || exit 2

targets=$(grep -rEo --include='*_test.go' '^func Fuzz[A-Za-z0-9_]*\(' internal cmd test |
	sed -E 's|^(.*)/[^/]+:func (Fuzz[A-Za-z0-9_]*)\($|./\1 \2|' | sort -u |
	grep -E -- "$pattern")
if [ -z "$targets" ]; then
	echo "no target matches $pattern" >&2
	exit 2
fi

failed=()
while read -r pkg name; do
	echo "=== $pkg $name (${minutes}m)"
	"$go" test -p 1 -vet=off -run '^$' -fuzz "^${name}\$" -fuzztime "${minutes}m" \
		-parallel "${FUZZ_PARALLEL:-1}" "$pkg" </dev/null || failed+=("$pkg $name")
done <<<"$targets"

if [ ${#failed[@]} -gt 0 ]; then
	printf 'FAILED: %s\n' "${failed[@]}" >&2
	exit 1
fi
