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

set -x
formal=$(cargo build --release --locked -p guard-service --bin user-connect \
    --no-default-features --message-format=json | executable)
formal_help=$("$formal" --help)
printf '%s\n' "$formal_help"
printf '%s\n' "$formal_help" | grep -F -- '--qa-baseline'
formal_symbols=$(nm "$formal" | awk '/DeadlineBarrier|qa_launch_deadline_adapter_fixture/')
formal_markers=$(strings "$formal" | awk '/qa_launch_deadline_adapter_fixture|qa-launch-deadline/')
[[ -z "$formal_symbols" && -z "$formal_markers" ]]
formal_rc=0
formal_rejection=$("$formal" --qa-launch-deadline 2>&1) || formal_rc=$?
[[ "$formal_rc" == 2 ]]
printf '%s\n' "$formal_rejection" | grep -F "unexpected argument '--qa-launch-deadline'"
printf 'formal_sha256=%s\n' "$(shasum -a 256 "$formal" | cut -d' ' -f1)"

qa=$(cargo test --release --locked -p guard-service --bin user-connect \
    --no-default-features --features qa-launch-deadline --no-run --message-format=json | executable)
qa_cases=$("$qa" --list)
printf '%s\n' "$qa_cases" | grep -Fx 'runtime::qa::qa_launch_deadline_adapter_fixture: test'
printf 'qa_fixture_sha256=%s\n' "$(shasum -a 256 "$qa" | cut -d' ' -f1)"
"$qa" runtime::qa::qa_launch_deadline_adapter_fixture --exact --nocapture
