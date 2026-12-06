#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/tree"
xcrun clang -c identity.c -o "$tmp/identity.o"
xcrun swiftc -D INSTALL_FS_TEST model.swift transaction.swift repair.swift ../verifier/receipt.swift tests/constants.swift tests/main.swift "$tmp/identity.o" -o "$tmp/fs-check"
"$tmp/fs-check" "$tmp/tree"
