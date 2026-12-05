#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
[[ $(uname -s) == Darwin ]] || { echo "需要 macOS" >&2; exit 1; }
cargo test --locked -p guard-service --bin user-connect
cargo test --locked -p guard-service --bin user-connect chrome::tests::real_chrome_verifies_proxy_before_local_test_navigation -- --exact --ignored
