#!/usr/bin/env bash
# The last step of a test job: what each package said and what failed or was
# skipped, from the output that tools/ci/go-test.sh kept. Skipped tests are
# listed only where go test ran with -v.
set -euo pipefail
log="${RUNNER_TEMP:?}/go-test.log"
if [ ! -f "$log" ]; then
	echo "no test ran"
	exit 0
fi
section() { # section TITLE PATTERN
	echo "== $1"
	grep -E "$2" "$log" || echo "(none)"
}
{
	section "packages" '^(ok|FAIL)[[:space:]]'
	section "failed tests, panics and build errors" '^[[:space:]]*--- FAIL|^panic: |\[(build|setup) failed\]|^vet: |^FAIL: '
	section "skipped tests" '^[[:space:]]*--- SKIP'
} | tee "$RUNNER_TEMP/summary.txt"
{
	echo '```'
	head -c 60000 "$RUNNER_TEMP/summary.txt"
	echo '```'
} >>"${GITHUB_STEP_SUMMARY:-/dev/null}"
