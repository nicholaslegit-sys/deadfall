#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
swiftc -D PORTABLE_TESTS -swift-version 5 \
    Sources/Deadfall/{MediaPolicy,ActivityTimeline,ChangeReview,DocumentVault}.swift \
    Sources/Deadfall/{Coverage,FilterPolicy,ReleasePolicy,SafetyChecks}.swift \
    Tests/Portable/main.swift -o "$work/check"
"$work/check"
python3 Tests/Portable/native.py
