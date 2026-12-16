#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
swiftc -swift-version 5 Sources/Deadfall/Coverage.swift Sources/Deadfall/SafetyChecks.swift Tests/Portable/main.swift -o "$work/check"
"$work/check"
