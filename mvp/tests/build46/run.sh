#!/bin/bash
set -euo pipefail
ulimit -c 0
cd "$(dirname "$0")/../../.."
d=$(mktemp -d /tmp/672-recorder.XXXXXXXX)
trap 'rm -rf "$d"' EXIT
for f in Diagnostics40.swift Info.plist; do
    git show "ce37ea385fd1fa29886d4409cc5bfc6a5362144b:mvp/app/$f" > "$d/$f"
done
cat > "$d/main.swift" <<'SWIFT'
import Foundation
precondition(Diagnostics40.Release.current?.build == 45)
for name in ["new","ordinary"] {
    let bytes = try Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[1]+"/"+name))
    precondition(Diagnostics40.Event.decode(bytes) == nil)
}
print("45 rejected 46 dispatch evidence and ordinary rows")
SWIFT
flags=(-D DIAGNOSTICS40_RECORDER_TEST -D DIAGNOSTICS44_CODEC_TEST -Xlinker -sectcreate -Xlinker __TEXT -Xlinker __cg_info -Xlinker)
swiftc "${flags[@]}" "$d/Info.plist" "$d/Diagnostics40.swift" "$d/main.swift" -o "$d/old"
for mode in -Onone -O; do
    mkdir -m 700 "$d/home$mode"
    swiftc "$mode" "${flags[@]}" mvp/app/Info.plist mvp/app/Diagnostics40{,Recorder,Runtime}.swift mvp/tests/build46/StopUT.swift -o "$d/test"
    "$d/test" "$d/home$mode"
    "$d/old" "$d/home$mode"
done
