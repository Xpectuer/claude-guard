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
xcrun clang -c trust.c -o "$tmp/trust.o"
xcrun clang trust-tests.c "$tmp/trust.o" -o "$tmp/trust-tests"
mkdir -p "$tmp/trust/parent"
echo "int main(void) { return 0; }" | xcrun clang -x c - -o "$tmp/trust/parent/test"
cp "$tmp/trust/parent/test" "$tmp/trust/other"
actual=$(/usr/bin/shasum -a 256 "$tmp/trust/parent/test")
pin=${actual%% *}
"$tmp/trust-tests" "$tmp/trust" "$tmp/trust/parent/test" wrong-pin invalid
"$tmp/trust-tests" "$tmp/trust" "$tmp/trust/parent/test" wrong-owner "$pin"
"$tmp/trust-tests" "$tmp/trust" "$tmp/trust/parent/test" run "$pin"
"$tmp/trust-tests" "$tmp/trust" "$tmp/trust/other" changed "$pin"
chmod +a "everyone allow write" "$tmp/trust/parent/test"
"$tmp/trust-tests" "$tmp/trust" "$tmp/trust/parent/test" refuse "$pin"
chmod -N "$tmp/trust/parent/test"
chmod +a "everyone allow add_file" "$tmp/trust/parent"
"$tmp/trust-tests" "$tmp/trust" "$tmp/trust/parent/test" refuse "$pin"
echo '受保护执行：无害程序正常，映射对象替换、祖先授权及文件授权均拒绝'
xcrun swiftc -D SELFTEST main.swift observation.swift approval-tests.swift "$tmp/trust.o" -o "$tmp/approval-tests"
"$tmp/approval-tests"
python3 build.py "$tmp/base"
python3 build.py "$tmp/upgrade" --version 1.0.1 --previous "$tmp/base"
python3 build.py "$tmp/next" --version 1.0.2 --previous "$tmp/upgrade"
for dir in "$tmp/base" "$tmp/upgrade" "$tmp/next"; do
    (cd "$dir" && /usr/bin/shasum -a 256 -c SHA256SUMS)
    if "$dir/install-verified"; then exit 1; else test "$?" = 77; fi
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
/usr/sbin/pkgutil --expand-full "$tmp/upgrade/ClaudeGuard-RepairTools-R3.pkg" "$tmp/tools-pkg"
entry_root="$tmp/tools-pkg/Payload/Library/PrivilegedHelperTools/com.claudeguard.repair-1.0.1"
test -x "$entry_root/repair-entry"
for flavor in normal qa hold; do
    cmp "$entry_root/repair-$flavor" "$tmp/tools-pkg/Payload/Applications/Claude Guard 修复.app/Contents/Resources/repair-$flavor"
done

mkdir "$tmp/untrusted-ticket"
cp "$tmp/base/guest-driver" "$tmp/untrusted-ticket/guest-driver"
cp "$tmp/next/guest-driver.identity" "$tmp/untrusted-ticket/guest-driver.identity"
if "$tmp/untrusted-ticket/guest-driver" identity-self; then exit 1; fi
