#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
[[ $(uname -s) == Darwin ]] || { echo "CLI launch gate requires macOS" >&2; exit 1; }
cargo test --locked -p guard-service --bin user-connect -- --nocapture
# Exercise the normal entry point with missing credentials. The fake executable
# uses its own path for the marker, independent of the child environment.
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cat > "$tmp/claude" <<'SH'
#!/bin/sh
touch "${0%/*}/called"
SH
chmod 700 "$tmp/claude"
rc=0
PATH="$tmp:$PATH" cargo run --locked -q -p guard-service --bin user-connect -- \
    --teamkey "$tmp/missing.teamkey" --mihomo "$tmp/no-kernel" --launch-cli || rc=$?
[[ $rc == 69 && ! -e "$tmp/called" ]]
echo "startup-failure code=$rc child_marker=false"
