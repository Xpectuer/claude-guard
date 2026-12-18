#!/bin/bash
# Only the schema UT is linked. No product entry points or account data.
set -euo pipefail
cd "$(dirname "$0")/.."
temp="$(mktemp -d)"
trap 'rm -rf "$temp"' EXIT
contents="$temp/Fixture.app/Contents"
mkdir -p "$contents/MacOS" "$contents/Resources/cli"
gui="$contents/MacOS/ClaudeGuardMVP"
cli="$contents/Resources/cli/guard-cli"
cp app/Info.plist "$contents/Info.plist"
sources=(-parse-as-library app/Diagnostics40.swift tests/Diagnostics40UT.swift)
section=(-Xlinker -sectcreate -Xlinker __TEXT -Xlinker __cg_info -Xlinker "$PWD/app/Info.plist")
swiftc "${sources[@]}" "${section[@]}" -o "$gui"
swiftc "${sources[@]}" "${section[@]}" -D AGENT_CLI -o "$cli"
swiftc "${sources[@]}" -D AGENT_CLI -o "$temp/missing"
sed 's/<string>43<\/string>/<integer>43<\/integer>/' app/Info.plist > "$temp/invalid.plist"
swiftc "${sources[@]}" -D AGENT_CLI -Xlinker -sectcreate -Xlinker __TEXT -Xlinker __cg_info \
  -Xlinker "$temp/invalid.plist" -o "$temp/invalid"
cp "$cli" "$temp/standalone"
cd "$temp"
"$gui"
"$cli"
"$temp/standalone"
"$temp/missing" --expect-unavailable
"$temp/invalid" --expect-unavailable
/usr/libexec/PlistBuddy -c 'Set :CFBundleVersion 44' "$contents/Info.plist"
"$gui" --expect-unavailable
"$cli" --expect-unavailable
rm "$contents/Info.plist"
"$gui" --expect-unavailable
"$cli" --expect-unavailable
echo "Diagnostics40ReleaseUT passed"
