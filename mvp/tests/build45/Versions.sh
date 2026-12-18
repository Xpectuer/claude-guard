#!/bin/bash
set -euo pipefail
ulimit -c 0
cd "$(dirname "$0")/../../.."
d=$(mktemp -d /tmp/672-recorder.XXXXXXXX)
trap 'rm -rf "$d"' EXIT
sed '/^@main$/d' mvp/tests/build44/CodecUT.swift > "$d/Codec.swift"
for version in 45 44; do
    mkdir -m 700 "$d/home$version"
    root=mvp/app
    if [[ $version == 44 ]]; then
        for f in Diagnostics40.swift Diagnostics40Recorder.swift Info.plist; do
            git show "3bc40d26834c37139387f1521c4152911770d025:mvp/app/$f" > "$d/$f"
        done
        root=$d
    fi
    swiftc -D DIAGNOSTICS40_RECORDER_TEST -D DIAGNOSTICS44_CODEC_TEST \
        -Xlinker -sectcreate -Xlinker __TEXT -Xlinker __cg_info -Xlinker "$root/Info.plist" \
        "$root"/Diagnostics40{,Recorder}.swift "$d/Codec.swift" mvp/tests/build45/Versions.swift -o "$d/test"
    "$d/test" "$d/home$version" "$version" "$d"
done
