#!/bin/sh
set -eu
cd "$(dirname "$0")"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
{
    echo 'import Foundation'
    sed -n '/^struct CommandResult {$/,/^}$/p; /^enum Probe44 {$/,/^}$/p' ../../app/main.swift
    cat ProbeUT.swift
} > "$work/main.swift"
for mode in -Onone -O; do
    swiftc "$mode" "$work/main.swift" -o "$work/ProbeUT"
    "$work/ProbeUT"
done
