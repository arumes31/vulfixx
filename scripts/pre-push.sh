#!/bin/sh
# scripts/pre-push.sh
# Fast local verification before pushing to remote repository

set -e

echo "==> Running local pre-push checks..."

if command -v golangci-lint >/dev/null 2>&1; then
    echo "--> Running golangci-lint..."
    golangci-lint run --timeout=10m
elif [ -f "$HOME/go/bin/golangci-lint" ]; then
    echo "--> Running golangci-lint ($HOME/go/bin/golangci-lint)..."
    "$HOME/go/bin/golangci-lint" run --timeout=10m
else
    echo "--> Skipping golangci-lint (not installed locally)"
fi

if command -v go >/dev/null 2>&1; then
    echo "--> Running fast unit tests (go test -short ./...)..."
    go test -short ./...
else
    # Not fatal: on machines where Go only runs in Docker this script is a git hook.
    echo "WARNING: go not found, unit tests were NOT run" >&2
    echo "==> Pre-push checks incomplete (no Go toolchain)."
    exit 0
fi

echo "==> Pre-push checks passed successfully!"
exit 0
