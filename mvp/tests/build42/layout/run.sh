#!/bin/bash
# Run in a macOS graphical session. No product entry point or live refresh.
set -eu
cd "$(dirname "$0")/../../.."
out=$(mktemp -d "${TMPDIR:-/tmp}/layout42.XXXXXXXX")
echo "$out"
grep -q '^// MARK: - entry point' app/main.swift
sed '/^\/\/ MARK: - entry point/,$d' app/main.swift > "$out/main.swift"
echo '#endif' >> "$out/main.swift"
swiftc -parse-as-library -target "$(uname -m)-apple-macos13.0" "$out/main.swift" \
    app/Menu036Core.swift app/Diagnostics40*.swift tests/build42/layout/Render.swift -o "$out/render"
"$out/render" "$out"
