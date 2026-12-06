#!/bin/sh
# Does not install packages, load jobs, or change network settings.
set -eu
cd "$(dirname "$0")"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
xcrun swiftc verifier/receipt.swift verifier/tests/main.swift -o "$tmp/receipt-tests"
"$tmp/receipt-tests" verifier/tests/pkgutil-1.1.0.plist
xcrun swiftc -D SELFTEST main.swift approval-tests.swift -o "$tmp/approval-tests"
"$tmp/approval-tests"
python3 build.py "$tmp/base"
python3 build.py "$tmp/upgrade" --version 1.0.1 --previous "$tmp/base"
for dir in "$tmp/base" "$tmp/upgrade"; do
    (cd "$dir" && /usr/bin/shasum -a 256 -c SHA256SUMS)
    /usr/sbin/pkgutil --expand-full "$dir/ClaudeGuard-Recovery.pkg" "$dir/expanded"
    /usr/bin/codesign --verify --strict "$dir/expanded/Payload/recovery"
    /usr/bin/cmp "$dir/verify-release" "$dir/expanded/Payload/verify"
    /bin/sh -n "$dir/expanded/Scripts/preinstall"
    /bin/sh -n "$dir/expanded/Scripts/postinstall"
    if /usr/bin/strings "$dir/expanded/Payload/recovery" | /usr/bin/grep -q install-test-pac; then exit 1; fi
done
/usr/bin/cmp "$tmp/base/verify-release" "$tmp/upgrade/expanded/Scripts/verify-prior"
