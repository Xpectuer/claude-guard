#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
[[ $(uname -s) == Darwin ]] || { echo "需要 macOS" >&2; exit 1; }

printf 'source_commit=%s\n' "$(git rev-parse HEAD)"
git diff --exit-code HEAD -- crates/guard-service
rustc --version

executable() {
    python3 -c '
import json
import sys
records = [json.loads(line) for line in sys.stdin]
[binary] = [
    r["executable"] for r in records
    if r.get("executable") and r["target"]["name"] == "user-connect"
]
print(binary)
'
}

reject_flag() {
    local bin="$1" flag="$2" output rc=0
    output=$("$bin" "$flag" 2>&1) || rc=$?
    [[ "$rc" == 2 ]]
    printf '%s\n' "$output" | grep -F "unexpected argument '$flag'"
}

set -x
formal=$(cargo build --release --locked -p guard-service --bin user-connect \
    --message-format=json | executable)
formal_help=$("$formal" --help)
printf '%s\n' "$formal_help"
for flag in --qa-launch-deadline --qa-baseline; do
    [[ "$formal_help" != *"$flag"* ]]
    reject_flag "$formal" "$flag"
done
formal_symbols=$(nm "$formal" | awk '/DeadlineBarrier|qa_launch_deadline_adapter_fixture/')
formal_markers=$(strings "$formal" | awk '/qa_launch_deadline_adapter_fixture|qa-launch-deadline|Reproduce dc372786 revocation/')
[[ -z "$formal_symbols" && -z "$formal_markers" ]]
printf 'formal_sha256=%s\n' "$(shasum -a 256 "$formal" | cut -d' ' -f1)"

baseline=$(cargo build --release --locked -p guard-service --bin user-connect \
    --features qa-baseline --message-format=json | executable)
baseline_help=$("$baseline" --help)
[[ "$baseline_help" == *"--qa-baseline"* ]]
[[ -n "$(strings "$baseline" | awk '/Reproduce dc372786 revocation/')" ]]
reject_flag "$baseline" --qa-launch-deadline
printf 'qa_baseline_sha256=%s\n' "$(shasum -a 256 "$baseline" | cut -d' ' -f1)"
cargo test --release --locked -p guard-service --bin user-connect \
    --features qa-baseline status::tests::revocation_contract -- --exact

qa=$(cargo test --release --locked -p guard-service --bin user-connect \
    --features qa-launch-deadline --no-run --message-format=json | executable)
qa_cases=$("$qa" --list)
printf '%s\n' "$qa_cases" | grep -Fx 'runtime::qa::qa_launch_deadline_adapter_fixture: test'
[[ -n "$(strings "$qa" | awk '/qa_launch_deadline_adapter_fixture/')" ]]
[[ -z "$(strings "$qa" | awk '/Reproduce dc372786 revocation/')" ]]
printf 'qa_fixture_sha256=%s\n' "$(shasum -a 256 "$qa" | cut -d' ' -f1)"
"$qa" runtime::qa::qa_launch_deadline_adapter_fixture --exact --nocapture
