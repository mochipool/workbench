#!/usr/bin/env bash
# go test, with its output kept for tools/ci/summary.sh. Run in the module.
set -euo pipefail
go test "$@" 2>&1 | tee -a "${RUNNER_TEMP:?}/go-test.log"
