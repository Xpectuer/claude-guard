#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/tree"
xcrun clang -c identity.c -o "$tmp/identity.o"
xcrun clang -c ../trust.c -o "$tmp/trust.o"
xcrun swiftc -import-objc-header ../trust.h -D INSTALL_FS_TEST model.swift transaction.swift repair.swift ../verifier/receipt.swift tests/constants.swift tests/main.swift "$tmp/identity.o" "$tmp/trust.o" -o "$tmp/fs-check"
"$tmp/fs-check" "$tmp/tree"
mkdir "$tmp/fresh"
xcrun swiftc -import-objc-header ../trust.h -D INSTALL_FS_TEST model.swift ../fresh/first.swift ../verifier/receipt.swift tests/constants.swift ../fresh/tests/main.swift "$tmp/identity.o" "$tmp/trust.o" -o "$tmp/first-check"
"$tmp/first-check" "$tmp/fresh"
