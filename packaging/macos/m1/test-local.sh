#!/bin/sh
# Does not install packages, load jobs, or change network settings.
set -eu
cd "$(dirname "$0")"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
upgrade/tests/run.sh
xcrun clang -c identity.c -o "$tmp/image-id.o"
xcrun swiftc driver-image/probe.swift driver-image/tests/main.swift "$tmp/image-id.o" -o "$tmp/image-tests"
"$tmp/image-tests"
xcrun swiftc verifier/receipt.swift verifier/tests/main.swift -o "$tmp/receipt-tests"
"$tmp/receipt-tests" verifier/tests/pkgutil-1.1.0.plist
xcrun swiftc -D SELFTEST main.swift observation.swift approval-tests.swift -o "$tmp/approval-tests"
"$tmp/approval-tests"
python3 build.py "$tmp/base"
python3 build.py "$tmp/upgrade" --version 1.0.1 --previous "$tmp/base"
python3 build.py "$tmp/next" --version 1.0.2 --previous "$tmp/upgrade"
for dir in "$tmp/base" "$tmp/upgrade" "$tmp/next"; do
    (cd "$dir" && /usr/bin/shasum -a 256 -c SHA256SUMS)
    "$dir/guest-driver" identity-self
    /usr/sbin/pkgutil --expand-full "$dir/ClaudeGuard-Recovery.pkg" "$dir/expanded"
    payload="$dir/expanded/Payload"
    if [ -d "$payload/image" ]; then payload="$payload/image"; fi
    /usr/bin/codesign --verify --strict "$payload/recovery"
    /usr/bin/cmp "$dir/verify-release" "$payload/verify"
    /bin/sh -n "$dir/expanded/Scripts/preinstall"
    /bin/sh -n "$dir/expanded/Scripts/postinstall"
    if /usr/bin/strings "$payload/recovery" | /usr/bin/grep -q install-test-pac; then exit 1; fi
done
test -x "$tmp/upgrade/expanded/Scripts/transaction"
test -f "$tmp/upgrade/ClaudeGuard-RepairTools-R3.pkg"

mkdir "$tmp/untrusted-ticket"
cp "$tmp/base/guest-driver" "$tmp/untrusted-ticket/guest-driver"
cp "$tmp/next/guest-driver.identity" "$tmp/untrusted-ticket/guest-driver.identity"
if "$tmp/untrusted-ticket/guest-driver" identity-self; then exit 1; fi
