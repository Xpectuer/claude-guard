#!/bin/bash
set -euo pipefail

# Run on the payload extracted from the final CI desktop installer.
platform="$1"
payload="$2"
paths=(
    'Applications/Claude Guard.app/Contents/MacOS/claude-guard-ui'
    'Library/Application Support/ClaudeGuard/bin/claude-guard-service'
    'Library/Application Support/ClaudeGuard/bin/mihomo'
)

lines=()
for path in "${paths[@]}"; do
    file="${payload}/${path}"
    name="${path##*/}"
    if [[ ! -f "${file}" || -L "${file}" ]]; then
        printf 'ERROR: %s payload missing regular file %s\n' "${platform}" "${name}" >&2
        exit 1
    fi
    if ! checksum="$(shasum -a 256 2>/dev/null < "${file}")"; then
        printf 'ERROR: %s payload SHA-256 failed for %s\n' "${platform}" "${name}" >&2
        exit 1
    fi
    digest="${checksum%% *}"
    if [[ ! "${digest}" =~ ^[0-9a-f]{64}$ ]]; then
        printf 'ERROR: %s payload SHA-256 invalid for %s\n' "${platform}" "${name}" >&2
        exit 1
    fi
    lines+=("${platform} ${name} sha256=${digest}")
done

printf '%s\n' "${lines[@]}"
if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
    {
        printf '### %s CI package payload SHA-256\n\n' "${platform}"
        printf '%s\n' 'The UI is a test fixture and the service is built with a test identity. These digests support traceability, cross-checks, and regression checks. Builds with the official identity provide the release baseline.'
        printf '\n```text\n'
        printf '%s\n' "${lines[@]}"
        printf '```\n'
    } >> "${GITHUB_STEP_SUMMARY}"
fi
