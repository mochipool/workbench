#!/usr/bin/env bash
# The tests of the packages that import spo/test/HELPER, those with "Real" in
# their name: the ones that ask for a real service. Fails unless a line matches
# MUST-PASS, so that a job whose tests all skipped is not a green one. Run in the
# module.
#
#   real-tests.sh HELPER MUST-PASS
set -euo pipefail
helper=$1 mustpass=$2
if [ ! -d "test/$helper" ]; then
	echo "::warning title=no real-service tests::spo/test/$helper is not in this commit"
	exit 0
fi
list=$(go list -f '{{.ImportPath}} {{join .TestImports " "}} {{join .XTestImports " "}} ' ./...)
mapfile -t pkgs < <(grep "/spo/test/$helper " <<<"$list" | cut -d' ' -f1)
if [ "${#pkgs[@]}" = 0 ]; then
	echo "::error title=no real-service tests::no package imports spo/test/$helper"
	exit 1
fi
echo "packages: ${pkgs[*]}"
out="$RUNNER_TEMP/$helper.log"
go test -v -p 1 -count=1 -timeout 30m -run Real "${pkgs[@]}" 2>&1 | tee "$out" | tee -a "$RUNNER_TEMP/go-test.log"
if ! grep -q -E -- "$mustpass" "$out"; then
	echo "::error title=nothing ran against the service::no line of the output matches $mustpass"
	exit 1
fi
