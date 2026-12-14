#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# The documented pre-push check: runs locally the steps of the `go` workflow's
# check job (.github/workflows/go.yml), in the same order. CI stays the merge
# gate; keep this script and that job in step.
set -euo pipefail
cd "$(dirname "$0")/.."

unformatted="$(gofmt -l .)"
if [ -n "$unformatted" ]; then
  echo "gofmt needed on:"
  echo "$unformatted"
  exit 1
fi

go mod tidy
git diff --exit-code go.mod go.sum

go vet ./...
go test -race ./...

# The committed example fixtures must still verify and export.
go run ./cmd/capsule-emit-dapr -dir examples/happy-path >/dev/null
go run ./cmd/capsule-emit-dapr -dir examples/cert-rotation >/dev/null
