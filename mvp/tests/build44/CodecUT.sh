#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../.."
scratch=$(mktemp -d /tmp/672-recorder.XXXXXXXX)
trap 'rm -rf "$scratch"' EXIT
for mode in -Onone -O; do
    mkdir -m 700 "$scratch/home$mode"
    swiftc "$mode" -D DIAGNOSTICS40_RECORDER_TEST -D DIAGNOSTICS44_CODEC_TEST \
        -Xlinker -sectcreate -Xlinker __TEXT -Xlinker __cg_info -Xlinker app/Info.plist \
        app/Diagnostics40{,Recorder}.swift tests/build44/CodecUT.swift -o "$scratch/codec"
    "$scratch/codec" "$scratch/home$mode"
    swiftc "$mode" -D DIAGNOSTICS40_MODEL_UT app/Diagnostics40.swift tests/Diagnostics40UT.swift -o "$scratch/model"
    "$scratch/model"
    swiftc "$mode" -D DIAGNOSTICS40_RECORDER_TEST app/Diagnostics40{,Recorder}.swift \
        tests/Diagnostics40RecorderUT.swift -o "$scratch/recorder"
    TMPDIR="$scratch" "$scratch/recorder"
done
