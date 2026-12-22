#!/usr/bin/env bash
# Divides internal/ports by context, on a clean tree. See main.go.
set -euo pipefail
cd "$(dirname "$0")/../../spo"
python3 ../tools/portsplit/pre.py
go run ../tools/portsplit/main.go
if [ -f ../tools/portsplit/post.py ]; then python3 ../tools/portsplit/post.py; fi
gofmt -w $(gofmt -l cmd internal test) && test -z "$(gofmt -l cmd internal test)"
