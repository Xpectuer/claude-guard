#!/bin/bash
set -euo pipefail
ulimit -c 0
cd "$(dirname "$0")/../../.."
d=$(mktemp -d /tmp/672-recorder.XXXXXXXX)
trap 'rm -rf "$d"' EXIT
base=2a9f4229ef5480f14ad6d14539d8f54b06c8eab6
for f in Diagnostics40{,Recorder,Runtime}.swift Info.plist; do
    git show "$base:mvp/app/$f" > "$d/$f"
done
# Reuse the full stop regression suite, sharing its deterministic trace at the first completed retry.
sed '/^        let full = try rows()$/a\
        try Versions.check(full)
' mvp/tests/build46/StopUT.swift > "$d/StopUT.swift"
grep -q 'try Versions.check(full)' "$d/StopUT.swift"
flags=(-D DIAGNOSTICS40_RECORDER_TEST -D DIAGNOSTICS44_CODEC_TEST
       -Xlinker -sectcreate -Xlinker __TEXT -Xlinker __cg_info -Xlinker)
for mode in -Onone -O; do
    mkdir -m 700 "$d/$mode"
    for build in 48 46; do
        root=mvp/app
        if [[ $build == 46 ]]; then root=$d; fi
        home="$d/$mode/$build"
        mkdir -m 700 "$home"
        swiftc "$mode" "${flags[@]}" "$root/Info.plist" "$root"/Diagnostics40{,Recorder,Runtime}.swift \
            "$d/StopUT.swift" mvp/tests/build48/Versions.swift -o "$d/test"
        "$d/test" "$home" "$build" "$d/$mode"
    done
    echo "$mode passed"
done
