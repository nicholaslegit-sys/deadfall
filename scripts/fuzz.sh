#!/bin/bash
# Fuzzes the parsers that read outside text (Tests/Fuzz/main.swift) for $1 seconds, 60 by default.
# Needs a swift.org toolchain with libFuzzer, as on Linux; Xcode's Swift doesn't ship it.
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
swiftc -D PORTABLE_TESTS -swift-version 5 -parse-as-library -sanitize=fuzzer,address -O \
    Sources/Deadfall/{MediaPolicy,ActivityTimeline,ChangeReview,DocumentVault}.swift \
    Sources/Deadfall/{Coverage,FilterPolicy,ReleasePolicy,SafetyChecks}.swift \
    Tests/Fuzz/main.swift -o "$work/fuzz"
mkdir "$work/corpus" && cp Tests/Fuzz/corpus/* "$work/corpus/"
"$work/fuzz" -max_total_time="${1:-60}" -max_len=4096 -timeout=10 -print_final_stats=1 "$work/corpus"
