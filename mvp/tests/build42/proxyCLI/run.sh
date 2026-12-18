#!/bin/sh
set -eu
cd "$(dirname "$0")"
src=../../../cli/AgentCLI.swift
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
if grep -Ei 'cli-proxy|system-proxy-backup|ProxySwitches|ProxyBackup|restoreDetailed|networksetup|\.disable\(|\.restore\b' "$src"; then exit 1; fi
# Keep branches intact. Replace process termination with returns, drop trace-only
# calls and substitute memory for external I/O and elapsed time.
sed -n '
/^    static func warnings()/,/^    }$/p
/^    static func status()/,/^    }$/p
/^    static func logs(/,/^    }$/p
/^    static func rejection(/,/^    }$/p
/^    static func removeFile(/,/^    static func start(_ path:/p
/^    static func start(_ path:/,/^    }$/ { /static func start(_ path:/!p; }
' "$src" | sed -E '
/let observation =|let stage: Diagnostics40|let call = observation|let startCall = observation|observation\?|Diagnostics40Trace|let cause: Diagnostics40|cause = \./d
s/ -> Never//g
s/(^|[ {])(fail|done|stop)\(/\1return \2(/g
s/return static func /static func /g
s/func return /func /g
s/finishCommand\(false\); exit\(1\)/return done(false)/
s/try\? Data\(contentsOf: path\)/fixtureKey/
s/try\? await Task.sleep\(nanoseconds: 1_000_000_000\)/break/
s/Date\(\).addingTimeInterval\(60\)/0/
s/Date\(\) < until/1 < until/
s/unlink\(url.path\)/memoryUnlink(url)/
s/errno == ENOENT/missing/
s/FileManager.default/Memory.shared/g
' > "$d/body"
if grep -En 'FileManager|contentsOf:|Process\(|Darwin|URLSession|Task\.|\b(unlink|exit|sleep|open)\(' "$d/body"; then exit 1; fi
cat Fixture.swift "$d/body" Cases.swift > "$d/main.swift"
for opt in -Onone -O; do
  swiftc "$opt" -parse-as-library "$d/main.swift" -o "$d/test"
  /usr/bin/time -l "$d/test"
done
