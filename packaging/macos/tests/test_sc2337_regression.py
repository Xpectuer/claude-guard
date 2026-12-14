"""Source-driven directional regression tests for all 30 macOS packaging SC2337 sites.

Verifies under macOS /bin/bash (Bash 3.2) with `set -euo pipefail`:
1. Source inventory & byte-for-byte pre-change baseline verification (no git
   history required in CI):
   - All 30 non-pipe `grep -Eq` sites across the 4 scripts match their exact
     form (16 trailing-newline here-strings, 14 no-newline process
     substitutions, 0 multi-segment expansions) and zero `printf ... | grep -Eq`
     pipelines remain.
   - Each site's reconstructed pre-change pipe line (with real double quotes
     wrapping the variable and no stray backslashes) matches the exact
     pre-change baseline line byte-for-byte.
   - Each fixed-regex site matches its exact single-quoted regex literal in
     source; each parameterized site matches `"${allowed_gid_regex}"`, and
     each caller is checked by script, line, helper, target and regex before
     checking coverage of the distinct regex values.
2. Source-extracted differential checks (30 x 6 = 180 normal pairs + 30
   synthetic >300KB early-match stress pairs):
   - Executes the ACTUAL `grep -Eq ...` expression extracted from each script
     line (never a separate command copy in SITES).
   - All 180 normal pairs: old (`set -o pipefail`) == new (`set -o pipefail`)
     byte-for-byte on stdin stream, stdout, stderr, and exit code.
   - All 30 synthetic >300KB early-match stress pairs: hard-asserts every site
     observes old_pipefail_rc == 141 (SIGPIPE -> shell false) and
     new_pipefail_rc == 0 (true), matching the old `set +o pipefail` baseline
     (rc == 0) with identical empty stdout/stderr. Note: >300KB scalar inputs
     (gid/port/count/sha256) are synthetic pipe-stress inputs exercising the
     pipefail mechanism, not claimed to be field-reachable OS scalar sizes.
3. Outer conditional directional semantics verbatim from the 4 scripts:
   - Original 6 ACL checks: on the exact same >300KB ACL input, hard-asserts
     old + `set +o pipefail` rejects (exit 1 + exact stderr, proving no word
     splitting), old + `set -euo pipefail` leaks (exit 0 + empty stderr), and
     new + `set -euo pipefail` rejects (exit 1 + exact stderr).
   - Group B (6 return 1 / continue), Group C (2 enter-ACL-validation), and
     Group D (16 negated/allowlist checks with valid pass + invalid rejection).
4. Real macOS `chmod +a` ACL end-to-end verification in an isolated temp dir.
"""

from __future__ import annotations

import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest


MACOS_DIR = Path(
    os.environ.get("CLAUDE_GUARD_MACOS_PKG_DIR", str(Path(__file__).resolve().parents[1]))
)
BASH = "/bin/bash"

ALLOW_RE = r"^[[:space:]]+[0-9]+:[[:space:]].*[[:space:]]allow[[:space:]]"
EXT_RE = r"[^[:space:]]"
TOKEN_RE = (
    r"^[[:space:]]+0:[[:space:]]+"
    r"(user:[^[:space:]]+|[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12})"
    r"[[:space:]]+allow[[:space:]]+(read,readattr|readattr,read|read)$"
)
HEX64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
MULTILINE_ACL_MIX = (
    " 0: group:everyone deny delete\n"
    " 1: user:alice allow read\n"
    " 2: group:staff deny write"
)
BIG_PAD = (
    " 1: group:everyone deny delete,append,writeattr,writeextattr,chown,readsecurity\n"
    * 4000
)

HERESTRING_LINE_RE = re.compile(
    r'^(?P<prefix>.*?)'
    r'(?P<cmd>grep -Eq (?P<regex>\'[^\']+\'|"[^"]+") <<< "(?P<var>\$\{[A-Za-z_][A-Za-z0-9_]*\})")'
    r'(?P<suffix>.*)$'
)
PROCSUB_LINE_RE = re.compile(
    r'^(?P<prefix>.*?)'
    r'(?P<cmd>grep -Eq (?P<regex>\'[^\']+\'|"[^"]+") < <\(printf \'%s\' "(?P<var>\$\{[A-Za-z_][A-Za-z0-9_]*\})"\))'
    r'(?P<suffix>.*)$'
)

# Real caller-passed regex sets audited against source invocations (no git required).
EXPECTED_CALLER_REGEXES: dict[tuple[str, str], set[str]] = {
    ("preinstall", "verify_root_dir_component"): {"^0$", "^(0|80)$", "^(0|1)$"},
    ("preinstall", "verify_root_file_if_exists"): {"^0$"},
    ("postinstall", "verify_root_dir_component"): {"^0$", "^(0|80)$", "^(0|1)$"},
    ("uninstall.sh", "verify_root_dir_component"): {"^0$", "^(0|80)$", "^(0|1)$"},
    ("uninstall.sh", "verify_root_file_if_exists"): {"^0$"},
}

# Frozen direct calls: (script, line) -> (helper, target token, GID regex).
EXPECTED_CALLERS = {
    ("preinstall", 159): ("verify_root_file_if_exists", '"${file_path}"', "^0$"),
    ("preinstall", 992): ("verify_root_dir_component", '"${entry}"', "^0$"),
    ("preinstall", 1002): ("verify_root_file_if_exists", '"${entry}"', "^0$"),
    ("preinstall", 1012): ("verify_root_file_if_exists", '"${entry}"', "^0$"),
    ("preinstall", 1019): ("verify_root_file_if_exists", '"${entry}"', "^0$"),
    ("preinstall", 1026): ("verify_root_file_if_exists", '"${entry}"', "^0$"),
    ("preinstall", 1033): ("verify_root_file_if_exists", '"${entry}"', "^0$"),
    ("preinstall", 1040): ("verify_root_file_if_exists", '"${entry}"', "^0$"),
    ("preinstall", 1044): ("verify_root_file_if_exists", '"${entry}"', "^0$"),
    ("preinstall", 1289): ("verify_root_dir_component", '"${support_dir}"', "^0$"),
    ("preinstall", 1290): ("verify_root_dir_component", '"${data_dir}"', "^0$"),
    ("preinstall", 1320): ("verify_root_dir_component", '"${app_path}"', "^(0|80)$"),
    ("preinstall", 1383): ("verify_root_dir_component", '"/Library"', "^0$"),
    ("preinstall", 1384): ("verify_root_dir_component", '"/Library/Application Support"', "^0$"),
    ("preinstall", 1385): ("verify_root_dir_component", '"${SUPPORT_DIR}"', "^0$"),
    ("preinstall", 1386): ("verify_root_dir_component", '"${BIN_DIR}"', "^0$"),
    ("preinstall", 1387): ("verify_root_dir_component", '"${DATA_DIR}"', "^0$"),
    ("preinstall", 1388): ("verify_root_dir_component", '"${SUPPORT_DIR}/scripts"', "^0$"),
    ("preinstall", 1389): ("verify_root_dir_component", '"/Library/Logs"', "^0$"),
    ("preinstall", 1390): ("verify_root_dir_component", '"${LOG_DIR}"', "^0$"),
    ("preinstall", 1391): ("verify_root_dir_component", '"/Library/LaunchDaemons"', "^0$"),
    ("preinstall", 1392): ("verify_root_dir_component", '"/Applications"', "^(0|80)$"),
    ("preinstall", 1393): ("verify_root_dir_component", '"/private"', "^0$"),
    ("preinstall", 1394): ("verify_root_dir_component", '"/private/var"', "^0$"),
    ("preinstall", 1395): ("verify_root_dir_component", '"${RUN_DIR}"', "^(0|1)$"),
    ("preinstall", 1397): ("verify_root_file_if_exists", '"${PLIST_PATH}"', "^0$"),
    ("preinstall", 1398): ("verify_root_file_if_exists", '"${LEGACY_PLIST_PATH}"', "^0$"),
    ("postinstall", 880): ("verify_root_dir_component", '"${entry}"', "^0$"),
    ("postinstall", 938): ("verify_root_dir_component", '"${SUPPORT_DIR}"', "^0$"),
    ("postinstall", 939): ("verify_root_dir_component", '"${BIN_DIR}"', "^0$"),
    ("postinstall", 940): ("verify_root_dir_component", '"${DATA_DIR}"', "^0$"),
    ("postinstall", 941): ("verify_root_dir_component", '"${SUPPORT_DIR}/scripts"', "^0$"),
    ("postinstall", 942): ("verify_root_dir_component", '"${LOG_DIR}"', "^0$"),
    ("postinstall", 961): ("verify_root_dir_component", '"${dir_path}"', "^0$"),
    ("postinstall", 1049): ("verify_root_dir_component", '"/Library"', "^0$"),
    ("postinstall", 1050): ("verify_root_dir_component", '"/Library/Application Support"', "^0$"),
    ("postinstall", 1051): ("verify_root_dir_component", '"/Library/Logs"', "^0$"),
    ("postinstall", 1052): ("verify_root_dir_component", '"/Library/LaunchDaemons"', "^0$"),
    ("postinstall", 1053): ("verify_root_dir_component", '"/Applications"', "^(0|80)$"),
    ("postinstall", 1054): ("verify_root_dir_component", '"/private"', "^0$"),
    ("postinstall", 1055): ("verify_root_dir_component", '"/private/var"', "^0$"),
    ("postinstall", 1056): ("verify_root_dir_component", '"${RUN_DIR}"', "^(0|1)$"),
    ("uninstall.sh", 442): ("verify_root_dir_component", '"${support_dir}"', "^0$"),
    ("uninstall.sh", 443): ("verify_root_dir_component", '"${data_dir}"', "^0$"),
    ("uninstall.sh", 445): ("verify_root_file_if_exists", '"${tx_path}"', "^0$"),
    ("uninstall.sh", 486): ("verify_root_dir_component", '"${support_dir}"', "^0$"),
    ("uninstall.sh", 498): ("verify_root_dir_component", '"${data_dir}"', "^0$"),
    ("uninstall.sh", 528): ("verify_root_file_if_exists", '"${tx_path}"', "^0$"),
    ("uninstall.sh", 547): ("verify_root_dir_component", '"${app_path}"', "^(0|80)$"),
    ("uninstall.sh", 616): ("verify_root_file_if_exists", '"${marker_path}"', "^0$"),
    ("uninstall.sh", 1320): ("verify_root_file_if_exists", '"${tx_file}"', "^0$"),
    ("uninstall.sh", 1545): ("verify_root_dir_component", '"${entry}"', "^0$"),
    ("uninstall.sh", 1550): ("verify_root_file_if_exists", '"${entry}"', "^0$"),
    ("uninstall.sh", 1578): ("verify_root_dir_component", '"/Library"', "^0$"),
    ("uninstall.sh", 1579): ("verify_root_dir_component", '"/Library/Application Support"', "^0$"),
    ("uninstall.sh", 1580): ("verify_root_dir_component", '"${SUPPORT_DIR}"', "^0$"),
    ("uninstall.sh", 1581): ("verify_root_dir_component", '"${BIN_DIR}"', "^0$"),
    ("uninstall.sh", 1582): ("verify_root_dir_component", '"${DATA_DIR}"', "^0$"),
    ("uninstall.sh", 1583): ("verify_root_dir_component", '"${SUPPORT_DIR}/scripts"', "^0$"),
    ("uninstall.sh", 1584): ("verify_root_dir_component", '"/Library/Logs"', "^0$"),
    ("uninstall.sh", 1585): ("verify_root_dir_component", '"${LOG_DIR}"', "^0$"),
    ("uninstall.sh", 1586): ("verify_root_dir_component", '"/Library/LaunchDaemons"', "^0$"),
    ("uninstall.sh", 1587): ("verify_root_dir_component", '"/Applications"', "^(0|80)$"),
    ("uninstall.sh", 1588): ("verify_root_dir_component", '"/private"', "^0$"),
    ("uninstall.sh", 1589): ("verify_root_dir_component", '"/private/var"', "^0$"),
    ("uninstall.sh", 1590): ("verify_root_dir_component", '"${RUN_DIR}"', "^(0|1)$"),
    ("uninstall.sh", 1591): ("verify_root_file_if_exists", '"${PLIST_PATH}"', "^0$"),
    ("uninstall.sh", 1592): ("verify_root_file_if_exists", '"${LEGACY_PLIST_PATH}"', "^0$"),
    ("uninstall.sh", 1598): ("verify_root_file_if_exists", '"${OWNERSHIP_MARKER}"', "^0$"),
}

# Each site:
# (id, script, line, func, form, var, regex_kind, regex_spec, test_regex_val,
#  polarity, match_single, nomatch_single, meta_val, expected_old_line)
SITES = [
    # preinstall (10)
    (
        1, "preinstall", 59, "check_no_allow_acl", "herestring", "acl_lines",
        "literal", ALLOW_RE, ALLOW_RE, "match_reject_exit1",
        " 0: user:alice allow read", " 0: group:everyone deny delete", " 0: user:a.b[0]+(x)^$*? allow read",
        '    if printf \'%s\\n\' "${acl_lines}" | grep -Eq \'^[[:space:]]+[0-9]+:[[:space:]].*[[:space:]]allow[[:space:]]\'; then',
    ),
    (
        2, "preinstall", 69, "check_no_extended_acl", "herestring", "acl_lines",
        "literal", EXT_RE, EXT_RE, "match_reject_exit1",
        " 0: group:everyone deny delete", "   ", "^$.*+?[](){}|\\",
        '    if printf \'%s\\n\' "${acl_lines}" | grep -Eq \'[^[:space:]]\'; then',
    ),
    (
        3, "preinstall", 109, "verify_root_dir_component", "procsub", "gid",
        "param", '"${allowed_gid_regex}"', r"^(0|80)$", "nomatch_reject_exit1",
        "80", "20", "^(0|80)$.*+?[0]",
        '        if ! printf \'%s\' "${gid}" | grep -Eq "${allowed_gid_regex}"; then',
    ),
    (
        4, "preinstall", 114, "verify_root_dir_component", "procsub", "gid",
        "param", '"${allowed_gid_regex}"', r"^0$", "nomatch_reject_exit1",
        "0", "80", "^0$.*+?[0]",
        '        if ! printf \'%s\' "${gid}" | grep -Eq "${allowed_gid_regex}"; then',
    ),
    (
        5, "preinstall", 145, "verify_root_file_if_exists", "procsub", "gid",
        "param", '"${allowed_gid_regex}"', r"^0$", "nomatch_reject_exit1",
        "0", "20", "^0$.*+?()",
        '    if ! printf \'%s\' "${gid}" | grep -Eq "${allowed_gid_regex}"; then',
    ),
    (
        6, "preinstall", 303, "verify_static_root_service_binary", "herestring", "acl_lines",
        "literal", EXT_RE, EXT_RE, "match_return1",
        " 0: user:bob deny write", "\t  ", ".*+?[]()^$|\\",
        '    if printf \'%s\\n\' "${acl_lines}" | grep -Eq \'[^[:space:]]\'; then',
    ),
    (
        7, "preinstall", 325, "verify_launchdaemon_bound_to_root", "herestring", "acl_lines",
        "literal", EXT_RE, EXT_RE, "match_continue",
        " 0: user:bob deny write", "  ", ".*+?[]()^$|\\",
        '        if printf \'%s\\n\' "${acl_lines}" | grep -Eq \'[^[:space:]]\'; then',
    ),
    (
        8, "preinstall", 926, "verify_handshake_token_file_if_exists", "herestring", "acl_lines",
        "literal", EXT_RE, EXT_RE, "match_enter_acl_validation",
        " 0: user:alice allow read", " ", ".*+?[]()^$|\\",
        '    if printf \'%s\\n\' "${acl_lines}" | grep -Eq \'[^[:space:]]\'; then',
    ),
    (
        9, "preinstall", 946, "verify_handshake_token_file_if_exists", "herestring", "acl_line",
        "literal", TOKEN_RE, TOKEN_RE, "nomatch_reject_exit1",
        " 0: user:alice allow read", " 0: user:alice allow read,write", " 0: user:a.b[0]+(x)^$*? allow read",
        '            if ! printf \'%s\\n\' "${acl_line}" | grep -Eq \'^[[:space:]]+0:[[:space:]]+(user:[^[:space:]]+|[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12})[[:space:]]+allow[[:space:]]+(read,readattr|readattr,read|read)$\'; then',
    ),
    (
        10, "preinstall", 1333, "verify_existing_app_bundle", "procsub", "gid",
        "literal", r"^(0|80)$", r"^(0|80)$", "nomatch_scan_err_break",
        "0", "20", "0.*80+[0-9]$",
        '        if [ "${uid}" -ne 0 ] || ! printf \'%s\' "${gid}" | grep -Eq \'^(0|80)$\'; then',
    ),

    # postinstall (8)
    (
        11, "postinstall", 58, "check_no_allow_acl", "herestring", "acl_lines",
        "literal", ALLOW_RE, ALLOW_RE, "match_reject_exit1",
        " 0: user:alice allow read", " 0: group:everyone deny delete", " 0: user:a.b[0]+(x)^$*? allow read",
        '    if printf \'%s\\n\' "${acl_lines}" | grep -Eq \'^[[:space:]]+[0-9]+:[[:space:]].*[[:space:]]allow[[:space:]]\'; then',
    ),
    (
        12, "postinstall", 68, "check_no_extended_acl", "herestring", "acl_lines",
        "literal", EXT_RE, EXT_RE, "match_reject_exit1",
        " 0: group:everyone deny delete", "   ", "^$.*+?[](){}|\\",
        '    if printf \'%s\\n\' "${acl_lines}" | grep -Eq \'[^[:space:]]\'; then',
    ),
    (
        13, "postinstall", 108, "verify_root_dir_component", "procsub", "gid",
        "param", '"${allowed_gid_regex}"', r"^(0|1)$", "nomatch_reject_exit1",
        "1", "80", "^(0|1)$.*+?[0]",
        '        if ! printf \'%s\' "${gid}" | grep -Eq "${allowed_gid_regex}"; then',
    ),
    (
        14, "postinstall", 113, "verify_root_dir_component", "procsub", "gid",
        "param", '"${allowed_gid_regex}"', r"^0$", "nomatch_reject_exit1",
        "0", "80", "^0$.*+?[0]",
        '        if ! printf \'%s\' "${gid}" | grep -Eq "${allowed_gid_regex}"; then',
    ),
    (
        15, "postinstall", 269, "verify_static_root_service_binary", "herestring", "acl_lines",
        "literal", EXT_RE, EXT_RE, "match_return1",
        " 0: user:bob deny write", "\t  ", ".*+?[]()^$|\\",
        '    if printf \'%s\\n\' "${acl_lines}" | grep -Eq \'[^[:space:]]\'; then',
    ),
    (
        16, "postinstall", 291, "verify_launchdaemon_bound_to_root", "herestring", "acl_lines",
        "literal", EXT_RE, EXT_RE, "match_continue",
        " 0: user:bob deny write", "  ", ".*+?[]()^$|\\",
        '        if printf \'%s\\n\' "${acl_lines}" | grep -Eq \'[^[:space:]]\'; then',
    ),
    (
        17, "postinstall", 894, "verify_existing_support_children_before_ownership", "herestring", "acl_lines",
        "literal", EXT_RE, EXT_RE, "match_enter_acl_validation",
        " 0: user:alice allow read", " ", ".*+?[]()^$|\\",
        '                if printf \'%s\\n\' "${acl_lines}" | grep -Eq \'[^[:space:]]\'; then',
    ),
    (
        18, "postinstall", 903, "verify_existing_support_children_before_ownership", "herestring", "acl_line",
        "literal", TOKEN_RE, TOKEN_RE, "nomatch_scan_err_break",
        " 0: 12345678-1234-1234-1234-1234567890ab allow read,readattr", " 0: user:alice allow write", " 0: user:a.b[0]+(x)^$*? allow read",
        '                        if [ "${acl_count}" -gt 1 ] || ! printf \'%s\\n\' "${acl_line}" | grep -Eq \'^[[:space:]]+0:[[:space:]]+(user:[^[:space:]]+|[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12})[[:space:]]+allow[[:space:]]+(read,readattr|readattr,read|read)$\'; then',
    ),

    # uninstall.sh (11)
    (
        19, "uninstall.sh", 76, "check_no_allow_acl", "herestring", "acl_lines",
        "literal", ALLOW_RE, ALLOW_RE, "match_reject_exit1",
        " 0: user:alice allow read", " 0: group:everyone deny delete", " 0: user:a.b[0]+(x)^$*? allow read",
        '    if printf \'%s\\n\' "${acl_lines}" | grep -Eq \'^[[:space:]]+[0-9]+:[[:space:]].*[[:space:]]allow[[:space:]]\'; then',
    ),
    (
        20, "uninstall.sh", 86, "check_no_extended_acl", "herestring", "acl_lines",
        "literal", EXT_RE, EXT_RE, "match_reject_exit1",
        " 0: group:everyone deny delete", "   ", "^$.*+?[](){}|\\",
        '    if printf \'%s\\n\' "${acl_lines}" | grep -Eq \'[^[:space:]]\'; then',
    ),
    (
        21, "uninstall.sh", 126, "verify_root_dir_component", "procsub", "gid",
        "param", '"${allowed_gid_regex}"', r"^(0|80)$", "nomatch_reject_exit1",
        "80", "20", "^(0|80)$.*+?[0]",
        '        if ! printf \'%s\' "${gid}" | grep -Eq "${allowed_gid_regex}"; then',
    ),
    (
        22, "uninstall.sh", 131, "verify_root_dir_component", "procsub", "gid",
        "param", '"${allowed_gid_regex}"', r"^0$", "nomatch_reject_exit1",
        "0", "80", "^0$.*+?[0]",
        '        if ! printf \'%s\' "${gid}" | grep -Eq "${allowed_gid_regex}"; then',
    ),
    (
        23, "uninstall.sh", 158, "verify_root_file_if_exists", "procsub", "gid",
        "param", '"${allowed_gid_regex}"', r"^0$", "nomatch_reject_exit1",
        "0", "20", "^0$.*+?()",
        '    if [ "${uid}" -ne 0 ] || ! printf \'%s\' "${gid}" | grep -Eq "${allowed_gid_regex}"; then',
    ),
    (
        24, "uninstall.sh", 560, "verify_app_bundle_if_exists", "procsub", "gid",
        "literal", r"^(0|80)$", r"^(0|80)$", "nomatch_scan_err_break",
        "80", "20", "0.*80+[0-9]$",
        '        if [ "${uid}" -ne 0 ] || ! printf \'%s\' "${gid}" | grep -Eq \'^(0|80)$\'; then',
    ),
    (
        25, "uninstall.sh", 784, "verify_static_root_service_binary", "herestring", "acl_lines",
        "literal", EXT_RE, EXT_RE, "match_return1",
        " 0: user:bob deny write", "\t  ", ".*+?[]()^$|\\",
        '    if printf \'%s\\n\' "${acl_lines}" | grep -Eq \'[^[:space:]]\'; then',
    ),
    (
        26, "uninstall.sh", 806, "verify_launchdaemon_bound_to_root", "herestring", "acl_lines",
        "literal", EXT_RE, EXT_RE, "match_continue",
        " 0: user:bob deny write", "  ", ".*+?[]()^$|\\",
        '        if printf \'%s\\n\' "${acl_lines}" | grep -Eq \'[^[:space:]]\'; then',
    ),
    (
        27, "uninstall.sh", 1889, "parse_proxy_state_tuple", "procsub", "port_raw",
        "literal", r"^[0-9]+$", r"^[0-9]+$", "nomatch_or_return1",
        "7890", "abc", "^[0-9]+$.*+?()",
        '        printf \'%s\' "${port_raw}" | grep -Eq \'^[0-9]+$\' || return 1',
    ),
    (
        28, "uninstall.sh", 1993, "restore_owned_system_proxies", "procsub", "entry_count",
        "literal", r"^[0-9]+$", r"^[0-9]+$", "nomatch_return1_err",
        "0", "abc", "^[0-9]+$.*+?()",
        '    if ! printf \'%s\' "${entry_count}" | grep -Eq \'^[0-9]+$\'; then',
    ),
    (
        29, "uninstall.sh", 2102, "restore_owned_system_proxies", "procsub", "cur_port",
        "literal", r"^[0-9]+$", r"^[0-9]+$", "nomatch_or_return1",
        "8080", "(null)", "^[0-9]+$.*+?()",
        '            printf \'%s\' "${cur_port}" | grep -Eq \'^[0-9]+$\' || return 1',
    ),

    # build-pkg.sh (1)
    (
        30, "build-pkg.sh", 207, "<top-level>", "procsub", "EXPECTED_PUBKEY_SHA256",
        "literal", r"^[0-9a-fA-F]{64}$", r"^[0-9a-fA-F]{64}$", "nomatch_reject_exit2",
        HEX64, "not-a-hex", "^[0-9a-fA-F]{64}$.*+?()",
        '    if ! printf \'%s\' "${EXPECTED_PUBKEY_SHA256}" | grep -Eq \'^[0-9a-fA-F]{64}$\'; then',
    ),
]


def parse_source_site(line: str, form: str) -> dict[str, str]:
    pattern = HERESTRING_LINE_RE if form == "herestring" else PROCSUB_LINE_RE
    m = pattern.match(line)
    if not m:
        raise AssertionError(f"Line does not match strict {form} form with double-quoted variable: {line!r}")
    prefix = m.group("prefix")
    cmd = m.group("cmd")
    regex_tok = m.group("regex")
    var_expr = m.group("var")
    suffix = m.group("suffix")
    if form == "herestring":
        old_producer = f'printf \'%s\\n\' "{var_expr}"'
        new_redir = f'<<< "{var_expr}"'
    else:
        old_producer = f'printf \'%s\' "{var_expr}"'
        new_redir = f'< <(printf \'%s\' "{var_expr}")'
    old_cmd = f"{old_producer} | grep -Eq {regex_tok}"
    old_line = f"{prefix}{old_cmd}{suffix}"
    return {
        "prefix": prefix,
        "cmd": cmd,
        "regex_tok": regex_tok,
        "var_expr": var_expr,
        "suffix": suffix,
        "old_producer": old_producer,
        "new_redir": new_redir,
        "old_cmd": old_cmd,
        "old_line": old_line,
    }


def run_bash(script: str, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [BASH, "-c", script, "_", *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )


def extract_function(script_name: str, func_name: str) -> str:
    lines = (MACOS_DIR / script_name).read_text(encoding="utf-8").splitlines()
    out: list[str] = []
    in_fn = False
    header = f"{func_name}() {{"
    for line in lines:
        if not in_fn and line == header:
            in_fn = True
        if in_fn:
            out.append(line)
            if line == "}":
                break
    if not out or out[-1] != "}":
        raise AssertionError(f"Could not extract {func_name} from {script_name}")
    return "\n".join(out)


def reconstruct_old_function_from_site(fn_code: str, site_line: str, form: str, expected_old_line: str) -> str:
    parsed = parse_source_site(site_line, form)
    if parsed["old_line"].encode("utf-8") != expected_old_line.encode("utf-8"):
        raise AssertionError(
            f"Reconstructed old line differs from baseline:\n"
            f"  got:      {parsed['old_line']!r}\n"
            f"  expected: {expected_old_line!r}"
        )
    if r'\"' in parsed["old_line"] or r"\\n" in parsed["old_line"]:
        raise AssertionError(f"Spurious backslash escaping in reconstructed old line: {parsed['old_line']!r}")
    count = fn_code.count(site_line)
    if count != 1:
        raise AssertionError(f"Expected exact 1 occurrence of site line in function, found {count}: {site_line!r}")
    return fn_code.replace(site_line, parsed["old_line"], 1)


HELPER_RE = re.compile(r"\b(verify_root_dir_component|verify_root_file_if_exists)\b(?!\(\))")
CALL_ARGS_RE = re.compile(
    r"""\s+("[^"]+"|\S+)\s+'([^']+)'(?:\s|$)"""
)


def audit_callers(script_lines: dict[str, list[str]]) -> dict[tuple[str, str], set[str]]:
    actual = {}
    for script, lines in script_lines.items():
        for lineno, line in enumerate(lines, 1):
            if line.lstrip().startswith("#"):
                continue
            helper = HELPER_RE.search(line)
            if not helper:
                continue
            args = CALL_ARGS_RE.match(line, helper.end())
            if not args or HELPER_RE.search(line, helper.end()):
                expected = EXPECTED_CALLERS.get((script, lineno), "<no call>")
                raise AssertionError(
                    f"{script}:{lineno}: expected {expected}, actual unparseable call {line.strip()!r}"
                )
            actual[script, lineno] = (helper.group(1), *args.groups())

    def describe(call):
        if call is None:
            return "<no call>"
        func, target, regex = call
        return f"{func} {target} '{regex}'"

    errors = []
    for key in sorted(EXPECTED_CALLERS.keys() | actual.keys()):
        expected = EXPECTED_CALLERS.get(key)
        observed = actual.get(key)
        if expected != observed:
            script, lineno = key
            errors.append(f"{script}:{lineno}: expected {describe(expected)}, actual {describe(observed)}")
    if errors:
        raise AssertionError("\n".join(errors))

    # Deduplicate only for the separate test-value coverage assertions.
    values: dict[tuple[str, str], set[str]] = {}
    for (script, _), (func, _, regex) in actual.items():
        values.setdefault((script, func), set()).add(regex)
    return values


class Sc2337RegressionTests(unittest.TestCase):
    def test_01_source_inventory_baseline_bytes_and_caller_audit(self):
        self.assertEqual(len(SITES), 30)
        self.assertEqual(sum(1 for s in SITES if s[4] == "herestring"), 16)
        self.assertEqual(sum(1 for s in SITES if s[4] == "procsub"), 14)

        discovered: list[tuple[str, int]] = []
        script_lines: dict[str, list[str]] = {}
        for script_name in ("preinstall", "postinstall", "uninstall.sh", "build-pkg.sh"):
            lines = (MACOS_DIR / script_name).read_text(encoding="utf-8").splitlines()
            script_lines[script_name] = lines
            for lineno, line in enumerate(lines, 1):
                if line.lstrip().startswith("#"):
                    continue
                self.assertIsNone(
                    re.search(r"printf\b.*\|\s*grep\s+-Eq\b", line),
                    f"Residual SC2337 pipe at {script_name}:{lineno}: {line}",
                )
                if "grep -Eq " in line:
                    discovered.append((script_name, lineno))

        observed_callers = audit_callers(script_lines)
        self.assertEqual(observed_callers, EXPECTED_CALLER_REGEXES)
        self.assertEqual(discovered, [(s[1], s[2]) for s in SITES])

        param_test_values_seen: set[str] = set()
        for (
            sid, script_name, lineno, func_name, form, var,
            regex_kind, regex_spec, test_regex_val, polarity,
            _, _, _, expected_old_line,
        ) in SITES:
            line = script_lines[script_name][lineno - 1]
            with self.subTest(site=sid, location=f"{script_name}:{lineno}"):
                parsed = parse_source_site(line, form)
                self.assertEqual(parsed["var_expr"], f"${{{var}}}")
                self.assertIn(f'"${{{var}}}"', line)
                self.assertIn(f'"${{{var}}}"', parsed["old_line"])
                self.assertNotIn(r'\"', parsed["old_line"])
                self.assertNotIn(r"\\n", parsed["old_line"])
                self.assertEqual(parsed["old_line"].encode("utf-8"), expected_old_line.encode("utf-8"))

                if regex_kind == "literal":
                    self.assertEqual(parsed["regex_tok"], f"'{regex_spec}'")
                    self.assertEqual(test_regex_val, regex_spec)
                else:
                    self.assertEqual(parsed["regex_tok"], regex_spec)
                    self.assertEqual(regex_spec, '"${allowed_gid_regex}"')
                    self.assertIn(test_regex_val, observed_callers[(script_name, func_name)])
                    param_test_values_seen.add(test_regex_val)

                if polarity in ("match_reject_exit1", "match_return1", "match_continue", "match_enter_acl_validation"):
                    self.assertIn("if grep -Eq ", line)
                elif polarity in ("nomatch_reject_exit1", "nomatch_reject_exit2", "nomatch_return1_err"):
                    self.assertIn("! grep -Eq ", line)
                elif polarity == "nomatch_scan_err_break":
                    self.assertIn("|| ! grep -Eq ", line)
                elif polarity == "nomatch_or_return1":
                    self.assertIn("|| return 1", line)

        # Ensure parameterized test values cover every distinct real caller regex across scripts.
        all_caller_regexes = set().union(*observed_callers.values())
        self.assertEqual(param_test_values_seen, all_caller_regexes)

    def test_01b_reject_existing_regex_at_wrong_call_site(self):
        scripts = {
            name: (MACOS_DIR / name).read_text(encoding="utf-8").splitlines()
            for name in ("preinstall", "postinstall", "uninstall.sh")
        }
        lines = scripts["preinstall"]
        target = 'verify_root_dir_component "${app_path}"'
        [lineno] = [i for i, line in enumerate(lines, 1) if line.strip().startswith(target)]
        lines[lineno - 1] = lines[lineno - 1].replace("'^(0|80)$'", "'^0$'")
        with self.assertRaises(AssertionError) as error:
            audit_callers(scripts)
        self.assertEqual(
            str(error.exception),
            f"preinstall:{lineno}: expected {target} '^(0|80)$', actual {target} '^0$'",
        )

    def test_02_source_extracted_180_normal_and_30_synthetic_sigpipe_comparisons(self):
        normal_checked = 0
        synthetic_checked = 0
        script_lines = {
            name: (MACOS_DIR / name).read_text(encoding="utf-8").splitlines()
            for name in ("preinstall", "postinstall", "uninstall.sh", "build-pkg.sh")
        }

        for (
            sid, script_name, lineno, _, form, var,
            regex_kind, _, test_regex_val, _,
            m_single, nm_single, meta_val, expected_old_line,
        ) in SITES:
            line = script_lines[script_name][lineno - 1]
            parsed = parse_source_site(line, form)
            self.assertEqual(parsed["old_line"].encode("utf-8"), expected_old_line.encode("utf-8"))

            bind_prefix = f'{var}="$1"\n'
            if regex_kind == "param":
                bind_prefix += 'allowed_gid_regex="$2"\n'

            old_bytes_cmd = f"set -euo pipefail\n{bind_prefix}{parsed['old_producer']}\n"
            new_bytes_cmd = f"set -euo pipefail\n{bind_prefix}cat {parsed['new_redir']}\n"
            old_nopf_cmd = f"set -u; set +o pipefail\n{bind_prefix}{parsed['old_cmd']}\n"
            old_pf_cmd = f"set -u; set -o pipefail\n{bind_prefix}{parsed['old_cmd']}\n"
            new_pf_cmd = f"set -u; set -o pipefail\n{bind_prefix}{parsed['cmd']}\n"

            normal_cases = [
                ("multiline_acl", MULTILINE_ACL_MIX),
                ("empty", ""),
                ("single_no_nl_match", m_single),
                ("single_no_nl_nomatch", nm_single),
                ("regex_metachars", meta_val),
                ("trailing_nl", m_single + "\n"),
            ]
            for cname, val in normal_cases:
                with self.subTest(site=sid, location=f"{script_name}:{lineno}", case=cname):
                    ob = run_bash(old_bytes_cmd, val, test_regex_val)
                    nb = run_bash(new_bytes_cmd, val, test_regex_val)
                    self.assertEqual((ob.returncode, ob.stdout, ob.stderr), (nb.returncode, nb.stdout, nb.stderr))

                    old_pf = run_bash(old_pf_cmd, val, test_regex_val)
                    old_nopf = run_bash(old_nopf_cmd, val, test_regex_val)
                    new_pf = run_bash(new_pf_cmd, val, test_regex_val)
                    self.assertEqual((old_pf.returncode, old_pf.stdout, old_pf.stderr), (new_pf.returncode, new_pf.stdout, new_pf.stderr))
                    self.assertEqual((old_nopf.returncode, old_nopf.stdout, old_nopf.stderr), (new_pf.returncode, new_pf.stdout, new_pf.stderr))
                    if cname == "single_no_nl_match":
                        self.assertEqual(new_pf.returncode, 0)
                    elif cname == "single_no_nl_nomatch":
                        self.assertEqual(new_pf.returncode, 1)
                    normal_checked += 1

            # Synthetic >300KB early-match stress input: hard-assert old pipefail=141 (false), new pipefail=0 (true), old nopipefail=0
            big_val = m_single + "\n" + BIG_PAD
            with self.subTest(site=sid, location=f"{script_name}:{lineno}", case="synthetic_gt_pipebuf_early_match"):
                ob = run_bash(old_bytes_cmd, big_val, test_regex_val)
                nb = run_bash(new_bytes_cmd, big_val, test_regex_val)
                self.assertEqual((ob.returncode, ob.stdout, ob.stderr), (nb.returncode, nb.stdout, nb.stderr))

                old_pf = run_bash(old_pf_cmd, big_val, test_regex_val)
                old_nopf = run_bash(old_nopf_cmd, big_val, test_regex_val)
                new_pf = run_bash(new_pf_cmd, big_val, test_regex_val)

                self.assertEqual(old_pf.returncode, 141, f"Expected SIGPIPE (141) on old pipe at {script_name}:{lineno}")
                self.assertEqual(old_pf.stdout, b"")
                self.assertEqual(old_pf.stderr, b"")

                self.assertEqual(new_pf.returncode, 0, f"Expected match (0) on new non-pipe at {script_name}:{lineno}")
                self.assertEqual(new_pf.stdout, b"")
                self.assertEqual(new_pf.stderr, b"")

                self.assertEqual((old_nopf.returncode, old_nopf.stdout, old_nopf.stderr), (0, b"", b""))
                synthetic_checked += 1

        self.assertEqual(normal_checked, 180)
        self.assertEqual(synthetic_checked, 30)

    def test_03_group_a_original_6_acl_rejections_nopipefail_vs_pipefail_vs_new(self):
        big_allow_first = " 0: user:attacker allow read,write\n" + BIG_PAD
        cases = [
            (1, "preinstall", 59, "check_no_allow_acl", "unexpected allow ACL entry on /fake/target", " 0: group:everyone deny delete"),
            (2, "preinstall", 69, "check_no_extended_acl", "unexpected extended ACL entry on /fake/target", "   \n\t "),
            (11, "postinstall", 58, "check_no_allow_acl", "unexpected allow ACL entry on /fake/target", " 0: group:everyone deny delete"),
            (12, "postinstall", 68, "check_no_extended_acl", "unexpected extended ACL entry on /fake/target", "   \n\t "),
            (19, "uninstall.sh", 76, "check_no_allow_acl", "unexpected allow ACL entry on /fake/target", " 0: group:everyone deny delete"),
            (20, "uninstall.sh", 86, "check_no_extended_acl", "unexpected extended ACL entry on /fake/target", "   \n\t "),
        ]
        by_id = {s[0]: s for s in SITES}
        for sid, script_name, lineno, fn_name, err_frag, clean_input in cases:
            site_line = (MACOS_DIR / script_name).read_text(encoding="utf-8").splitlines()[lineno - 1]
            expected_old_line = by_id[sid][13]
            fn_code = extract_function(script_name, fn_name)
            old_fn_code = reconstruct_old_function_from_site(fn_code, site_line, "herestring", expected_old_line)
            self.assertNotIn(r'\"', old_fn_code)
            self.assertIn('printf \'%s\\n\' "${acl_lines}" | grep -Eq', old_fn_code)

            expected_err = f"ERROR: security boundary violation: {err_frag}\n".encode()
            harness_pf = (
                'set -euo pipefail\n'
                'MOCK_ACL="$1"\n'
                'inspect_extended_acl_lines() { printf "%s" "${MOCK_ACL}"; }\n'
                'eval "$2"\n'
                '"$3" "/fake/target"\n'
            )
            harness_nopf = (
                'set -eu; set +o pipefail\n'
                'MOCK_ACL="$1"\n'
                'inspect_extended_acl_lines() { printf "%s" "${MOCK_ACL}"; }\n'
                'eval "$2"\n'
                '"$3" "/fake/target"\n'
            )
            with self.subTest(site=sid, script=script_name, fn=fn_name):
                # 1) Old pipe with pipefail OFF rejects cleanly (exit 1 + exact stderr), proving quotes/no word-splitting
                res_old_nopf = run_bash(harness_nopf, big_allow_first, old_fn_code, fn_name)
                self.assertEqual(res_old_nopf.returncode, 1)
                self.assertEqual(res_old_nopf.stdout, b"")
                self.assertEqual(res_old_nopf.stderr, expected_err)

                # 2) Exact same >300KB input: old pipe with pipefail ON leaks (exit 0 + empty stderr)
                res_old_leak = run_bash(harness_pf, big_allow_first, old_fn_code, fn_name)
                self.assertEqual(res_old_leak.returncode, 0)
                self.assertEqual(res_old_leak.stdout, b"")
                self.assertEqual(res_old_leak.stderr, b"")

                # 3) Exact same >300KB input: new verbatim function with pipefail ON takes true rejection branch
                res_new_big = run_bash(harness_pf, big_allow_first, fn_code, fn_name)
                self.assertEqual(res_new_big.returncode, 1)
                self.assertEqual(res_new_big.stdout, b"")
                self.assertEqual(res_new_big.stderr, expected_err)

                # Non-matching and empty inputs pass cleanly
                res_clean = run_bash(harness_pf, clean_input, fn_code, fn_name)
                self.assertEqual((res_clean.returncode, res_clean.stdout, res_clean.stderr), (0, b"", b""))
                res_empty = run_bash(harness_pf, "", fn_code, fn_name)
                self.assertEqual((res_empty.returncode, res_empty.stdout, res_empty.stderr), (0, b"", b""))

    def test_04_group_b_return1_and_continue_acl_sites(self):
        big_acl = " 0: user:bob deny write\n" + BIG_PAD
        by_id = {s[0]: s for s in SITES}

        # 3x verify_static_root_service_binary (match -> return 1, non-match -> return 0)
        for sid, script_name, lineno in ((6, "preinstall", 303), (15, "postinstall", 269), (25, "uninstall.sh", 784)):
            site_line = (MACOS_DIR / script_name).read_text(encoding="utf-8").splitlines()[lineno - 1]
            fn_code = extract_function(script_name, "verify_static_root_service_binary")
            old_code = reconstruct_old_function_from_site(fn_code, site_line, "herestring", by_id[sid][13])
            fn_code_stubbed = fn_code.replace("/usr/bin/stat", "fake_stat")
            old_code_stubbed = old_code.replace("/usr/bin/stat", "fake_stat")

            harness_pf = (
                'set -euo pipefail\n'
                'MOCK_ACL="$1"\n'
                'is_valid_macos_macho_binary() { return 0; }\n'
                'fake_stat() { case "$2" in %u|%g) echo 0 ;; %OLp) echo 755 ;; esac; }\n'
                'inspect_extended_acl_lines() { printf "%s" "${MOCK_ACL}"; }\n'
                'eval "$2"\n'
                'verify_static_root_service_binary "/fake/svc"\n'
            )
            harness_nopf = harness_pf.replace("set -euo pipefail", "set -eu; set +o pipefail", 1)
            with self.subTest(site=sid, script=script_name, fn="verify_static_root_service_binary"):
                self.assertEqual(run_bash(harness_nopf, big_acl, old_code_stubbed).returncode, 1)
                self.assertEqual(run_bash(harness_pf, big_acl, old_code_stubbed).returncode, 0)  # old leaks
                self.assertEqual(run_bash(harness_pf, big_acl, fn_code_stubbed).returncode, 1)   # new returns 1
                self.assertEqual(run_bash(harness_pf, " 0: user:bob deny write", fn_code_stubbed).returncode, 1)
                self.assertEqual(run_bash(harness_pf, "", fn_code_stubbed).returncode, 0)

        # 3x verify_launchdaemon_bound_to_root (match -> continue/skip candidate -> return 1; empty -> proceed -> return 0)
        with tempfile.TemporaryDirectory() as tmp:
            support_dir = Path(tmp) / "support"
            (support_dir / "bin").mkdir(parents=True)
            plist = Path(tmp) / "svc.plist"
            plist.write_text("dummy", encoding="utf-8")
            svc_real = str((support_dir.resolve() / "bin" / "claude-guard-service"))

            for sid, script_name, lineno in ((7, "preinstall", 325), (16, "postinstall", 291), (26, "uninstall.sh", 806)):
                site_line = (MACOS_DIR / script_name).read_text(encoding="utf-8").splitlines()[lineno - 1]
                fn_code = extract_function(script_name, "verify_launchdaemon_bound_to_root")
                old_code = reconstruct_old_function_from_site(fn_code, site_line, "herestring", by_id[sid][13])
                fn_stub = fn_code.replace("/usr/bin/stat", "fake_stat").replace("/usr/bin/plutil", "fake_plutil")
                old_stub = old_code.replace("/usr/bin/stat", "fake_stat").replace("/usr/bin/plutil", "fake_plutil")

                harness_pf = (
                    'set -euo pipefail\n'
                    'MOCK_ACL="$1"\n'
                    'PLIST_PATH="$3"\n'
                    'LEGACY_PLIST_PATH="/nonexistent/legacy.plist"\n'
                    'FAKE_PROG0="$4"\n'
                    'fake_stat() { case "$2" in %u|%g) echo 0 ;; %OLp) echo 644 ;; esac; }\n'
                    'fake_plutil() { printf "%s\\n" "${FAKE_PROG0}"; }\n'
                    'inspect_extended_acl_lines() { printf "%s" "${MOCK_ACL}"; }\n'
                    'verify_static_root_service_binary() { return 0; }\n'
                    'eval "$2"\n'
                    'verify_launchdaemon_bound_to_root "$5"\n'
                )
                harness_nopf = harness_pf.replace("set -euo pipefail", "set -eu; set +o pipefail", 1)
                with self.subTest(site=sid, script=script_name, fn="verify_launchdaemon_bound_to_root"):
                    self.assertEqual(run_bash(harness_nopf, big_acl, old_stub, str(plist), svc_real, str(support_dir)).returncode, 1)
                    self.assertEqual(run_bash(harness_pf, big_acl, old_stub, str(plist), svc_real, str(support_dir)).returncode, 0)
                    self.assertEqual(run_bash(harness_pf, big_acl, fn_stub, str(plist), svc_real, str(support_dir)).returncode, 1)
                    self.assertEqual(run_bash(harness_pf, "", fn_stub, str(plist), svc_real, str(support_dir)).returncode, 0)

    def test_05_group_c_enter_acl_validation_and_token_acl_line_checks(self):
        # Covers sites #08 (preinstall:926), #09 (preinstall:946), #17 (postinstall:894), #18 (postinstall:903)
        big_multi_acl = " 0: user:alice allow read\n" + BIG_PAD
        valid_single_acl = " 0: user:alice allow read"
        invalid_single_acl = " 0: user:alice allow read,write"
        by_id = {s[0]: s for s in SITES}

        with tempfile.TemporaryDirectory() as tmp:
            # preinstall: verify_handshake_token_file_if_exists
            tok = Path(tmp) / "ipc-handshake.token"
            tok.write_text("tok", encoding="utf-8")
            pre_line = (MACOS_DIR / "preinstall").read_text(encoding="utf-8").splitlines()[926 - 1]
            fn_pre_raw = extract_function("preinstall", "verify_handshake_token_file_if_exists")
            old_pre_raw = reconstruct_old_function_from_site(fn_pre_raw, pre_line, "herestring", by_id[8][13])
            fn_pre = fn_pre_raw.replace("/usr/bin/stat", "fake_stat")
            old_pre = old_pre_raw.replace("/usr/bin/stat", "fake_stat")

            harness_pre_pf = (
                'set -euo pipefail\n'
                'MOCK_ACL="$1"\n'
                'MOCK_MODE="$3"\n'
                'verify_no_symlink_if_exists() { return 0; }\n'
                'fake_stat() { case "$2" in %u|%g) echo 0 ;; %Mp%OLp) echo "${MOCK_MODE}" ;; esac; }\n'
                'inspect_extended_acl_lines() { printf "%s" "${MOCK_ACL}"; }\n'
                'eval "$2"\n'
                'verify_handshake_token_file_if_exists "$4"\n'
            )
            harness_pre_nopf = harness_pre_pf.replace("set -euo pipefail", "set -eu; set +o pipefail", 1)

            # #08 + #09: valid single-UID read ACL enters ACL branch and PASSES (not reject!)
            r_valid = run_bash(harness_pre_pf, valid_single_acl, fn_pre, "0600", str(tok))
            self.assertEqual(r_valid.returncode, 0, r_valid.stderr)
            # #09 negative: invalid ACL line rejected by `! grep -Eq` with exit 1 + exact stderr
            r_invalid = run_bash(harness_pre_pf, invalid_single_acl, fn_pre, "0600", str(tok))
            self.assertEqual(r_invalid.returncode, 1)
            self.assertIn(b"unexpected ACL entry on ", r_invalid.stderr)
            # #08 >300KB multi-line ACL: old nopipefail rejects, old pipefail leaks, new rejects
            self.assertEqual(run_bash(harness_pre_nopf, big_multi_acl, old_pre, "0600", str(tok)).returncode, 1)
            self.assertEqual(run_bash(harness_pre_pf, big_multi_acl, old_pre, "0600", str(tok)).returncode, 0)
            r_new_rej = run_bash(harness_pre_pf, big_multi_acl, fn_pre, "0600", str(tok))
            self.assertEqual(r_new_rej.returncode, 1)
            self.assertIn(b"unexpected extra ACL entries on ", r_new_rej.stderr)
            # Empty ACL enters else branch: 0600 passes, 0644 rejects
            self.assertEqual(run_bash(harness_pre_pf, "", fn_pre, "0600", str(tok)).returncode, 0)
            self.assertEqual(run_bash(harness_pre_pf, "", fn_pre, "0644", str(tok)).returncode, 1)

            # postinstall: verify_existing_support_children_before_ownership
            sup = Path(tmp) / "ClaudeGuard"
            sup.mkdir()
            (sup / "ipc-handshake.token").write_text("tok", encoding="utf-8")
            post_line = (MACOS_DIR / "postinstall").read_text(encoding="utf-8").splitlines()[894 - 1]
            fn_post_raw = extract_function("postinstall", "verify_existing_support_children_before_ownership")
            old_post_raw = reconstruct_old_function_from_site(fn_post_raw, post_line, "herestring", by_id[17][13])
            fn_post = fn_post_raw.replace("/usr/bin/stat", "fake_stat")
            old_post = old_post_raw.replace("/usr/bin/stat", "fake_stat")

            harness_post_pf = (
                'set -euo pipefail\n'
                'MOCK_ACL="$1"\n'
                'SUPPORT_DIR="$3"\n'
                'DATA_DIR="${SUPPORT_DIR}/data"\n'
                'is_exact_hex24_temp_name() { return 1; }\n'
                'fake_stat() { case "$2" in %u|%g) echo 0 ;; %OLp) echo 600 ;; %Mp%OLp) echo 0600 ;; esac; }\n'
                'inspect_extended_acl_lines() { printf "%s" "${MOCK_ACL}"; }\n'
                'eval "$2"\n'
                'verify_existing_support_children_before_ownership "${SUPPORT_DIR}"\n'
            )
            harness_post_nopf = harness_post_pf.replace("set -euo pipefail", "set -eu; set +o pipefail", 1)

            r_p_valid = run_bash(harness_post_pf, valid_single_acl, fn_post, str(sup))
            self.assertEqual(r_p_valid.returncode, 0, r_p_valid.stderr)
            r_p_invalid = run_bash(harness_post_pf, invalid_single_acl, fn_post, str(sup))
            self.assertEqual(r_p_invalid.returncode, 1)
            self.assertIn(b"ERROR: unexpected ACL entry on token ", r_p_invalid.stderr)
            self.assertEqual(run_bash(harness_post_nopf, big_multi_acl, old_post, str(sup)).returncode, 1)
            self.assertEqual(run_bash(harness_post_pf, big_multi_acl, old_post, str(sup)).returncode, 0)
            r_p_new = run_bash(harness_post_pf, big_multi_acl, fn_post, str(sup))
            self.assertEqual(r_p_new.returncode, 1)
            self.assertIn(b"ERROR: unexpected ACL entry on token ", r_p_new.stderr)
            self.assertEqual(run_bash(harness_post_pf, "", fn_post, str(sup)).returncode, 0)

    def test_06_group_d_negated_allowlist_gid_port_count_sha256_directions(self):
        # Covers all 14 remaining Group D sites (#03,#04,#05,#10,#13,#14,#21,#22,#23,#24,#27,#28,#29,#30;
        # #09 and #18 were already verified end-to-end in test_05)
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp) / "dir"
            d.mkdir()
            f = Path(tmp) / "file"
            f.write_text("x", encoding="utf-8")

            # 1) verify_root_dir_component (6 sites: preinstall:109,114; postinstall:108,113; uninstall.sh:126,131)
            for script_name in ("preinstall", "postinstall", "uninstall.sh"):
                fn_code = extract_function(script_name, "verify_root_dir_component").replace(
                    "/usr/bin/stat", "fake_stat"
                )
                harness = (
                    'set -euo pipefail\n'
                    'MOCK_GID="$1"\n'
                    'MOCK_MODE="$2"\n'
                    'verify_no_symlink_if_exists() { return 0; }\n'
                    'verify_no_symlink() { return 0; }\n'
                    'check_no_allow_acl() { return 0; }\n'
                    'check_no_extended_acl() { return 0; }\n'
                    'fake_stat() { case "$2" in %u) echo 0 ;; %g) echo "${MOCK_GID}" ;; %OLp) echo "${MOCK_MODE}" ;; esac; }\n'
                    'eval "$3"\n'
                    'verify_root_dir_component "$4" "$5" "$6" "$7"\n'
                )
                with self.subTest(script=script_name, branch="group_writable_gid"):
                    self.assertEqual(run_bash(harness, "80", "775", fn_code, str(d), r"^(0|80)$", "1", "0").returncode, 0)
                    self.assertEqual(run_bash(harness, "1", "775", fn_code, str(d), r"^(0|1)$", "1", "0").returncode, 0)
                    bad = run_bash(harness, "20", "775", fn_code, str(d), r"^(0|80)$", "1", "0")
                    self.assertEqual(bad.returncode, 1)
                    self.assertIn(b"ERROR: untrusted group gid=20 on group-writable directory", bad.stderr)
                with self.subTest(script=script_name, branch="ro_require_gid"):
                    self.assertEqual(run_bash(harness, "0", "755", fn_code, str(d), r"^0$", "0", "1").returncode, 0)
                    bad = run_bash(harness, "80", "755", fn_code, str(d), r"^0$", "0", "1")
                    self.assertEqual(bad.returncode, 1)
                    self.assertIn(b"ERROR: untrusted group gid=80", bad.stderr)

            # 2) verify_root_file_if_exists (2 sites: preinstall:145; uninstall.sh:158)
            for script_name, err_sub in (
                ("preinstall", b"ERROR: untrusted file group gid=20"),
                ("uninstall.sh", b"ERROR: untrusted file owner/group (0:20)"),
            ):
                fn_code = extract_function(script_name, "verify_root_file_if_exists").replace(
                    "/usr/bin/stat", "fake_stat"
                )
                harness = (
                    'set -euo pipefail\n'
                    'MOCK_GID="$1"\n'
                    'verify_no_symlink_if_exists() { return 0; }\n'
                    'check_no_extended_acl() { return 0; }\n'
                    'fake_stat() { case "$2" in %u) echo 0 ;; %g) echo "${MOCK_GID}" ;; %OLp) echo 644 ;; esac; }\n'
                    'eval "$2"\n'
                    'verify_root_file_if_exists "$3" "^0$"\n'
                )
                with self.subTest(script=script_name, fn="verify_root_file_if_exists"):
                    self.assertEqual(run_bash(harness, "0", fn_code, str(f)).returncode, 0)
                    bad = run_bash(harness, "20", fn_code, str(f))
                    self.assertEqual(bad.returncode, 1)
                    self.assertIn(err_sub, bad.stderr)

            # 3) app bundle gid scan (2 sites: preinstall:1333 verify_existing_app_bundle; uninstall.sh:560 verify_app_bundle_if_exists)
            app = Path(tmp) / "Test.app"
            app.mkdir()
            (app / "entry").write_text("x", encoding="utf-8")
            for script_name, fn_name in (
                ("preinstall", "verify_existing_app_bundle"),
                ("uninstall.sh", "verify_app_bundle_if_exists"),
            ):
                fn_code = extract_function(script_name, fn_name).replace("/usr/bin/stat", "fake_stat")
                harness = (
                    'set -euo pipefail\n'
                    'MOCK_GID="$1"\n'
                    'verify_no_symlink_if_exists() { return 0; }\n'
                    'verify_root_dir_component() { return 0; }\n'
                    'check_no_allow_acl() { return 0; }\n'
                    'verify_app_bundle_identity_if_exists() { return 0; }\n'
                    'fake_stat() { case "$2" in %u) echo 0 ;; %g) echo "${MOCK_GID}" ;; %OLp) echo 644 ;; esac; }\n'
                    'eval "$2"\n'
                    '"$3" "$4"\n'
                )
                with self.subTest(script=script_name, fn=fn_name):
                    self.assertEqual(run_bash(harness, "80", fn_code, fn_name, str(app)).returncode, 0)
                    bad = run_bash(harness, "20", fn_code, fn_name, str(app))
                    self.assertEqual(bad.returncode, 1)
                    self.assertIn(b"ERROR: untrusted owner/group (0:20) inside", bad.stderr)

            # 4) uninstall.sh:1889 parse_proxy_state_tuple (`grep -Eq '^[0-9]+$' ... || return 1`)
            fn_tuple = extract_function("uninstall.sh", "parse_proxy_state_tuple")
            harness_tuple = (
                'set -euo pipefail\n'
                'MOCK_PORT="$1"\n'
                'extract_typed_marker_field() { case "$1" in *.enabled) echo true ;; *.server) echo 127.0.0.1 ;; *.port) printf "%s" "${MOCK_PORT}" ;; esac; }\n'
                'normalize_strict_bool() { echo true; }\n'
                'eval "$2"\n'
                'parse_proxy_state_tuple "p" "hostport"\n'
            )
            ok_tuple = run_bash(harness_tuple, "7890", fn_tuple)
            self.assertEqual(ok_tuple.returncode, 0)
            self.assertEqual(ok_tuple.stdout, b"true|127.0.0.1|7890\n")
            self.assertEqual(run_bash(harness_tuple, "abc", fn_tuple).returncode, 1)

            # 5) uninstall.sh:1993 & 2102 restore_owned_system_proxies (entry_count & cur_port)
            fn_restore = extract_function("uninstall.sh", "restore_owned_system_proxies").replace(
                "/usr/bin/plutil", "fake_plutil"
            )
            marker = Path(tmp) / "managed-network-state.json"
            marker.write_text("{}", encoding="utf-8")
            harness_count = (
                'set -euo pipefail\n'
                'OWNERSHIP_MARKER="$1"\n'
                'MOCK_COUNT="$2"\n'
                'fake_plutil() { if [ "$1" = "-convert" ]; then return 0; fi; printf "%s" "${MOCK_COUNT}"; }\n'
                'require_marker_type() { return 0; }\n'
                'eval "$3"\n'
                'restore_owned_system_proxies\n'
            )
            self.assertEqual(run_bash(harness_count, str(marker), "0", fn_restore).returncode, 0)
            bad_count = run_bash(harness_count, str(marker), "abc", fn_restore)
            self.assertEqual(bad_count.returncode, 1)
            self.assertIn(b"ERROR: invalid owned_system_proxies count 'abc'", bad_count.stderr)

            harness_curport = (
                'set -euo pipefail\n'
                'OWNERSHIP_MARKER="$1"\n'
                'MOCK_CUR_PORT="$2"\n'
                'fake_plutil() { if [ "$1" = "-convert" ]; then return 0; fi; echo 1; }\n'
                'require_marker_type() { return 0; }\n'
                'extract_typed_marker_field() { case "$1" in *.proxy_type) echo web ;; *) echo val ;; esac; }\n'
                'verify_macos_service_identity() { return 0; }\n'
                'RESTORED_FLAG=false\n'
                'extract_optional_bool_flag() { case "$1" in *.restored) echo "${RESTORED_FLAG}" ;; *) echo false ;; esac; }\n'
                'parse_proxy_state_tuple() { echo "false||0"; }\n'
                'networksetup() { echo "Enabled: No"; }\n'
                'parse_networksetup_required_kv() { case "$2" in Enabled) echo No ;; Server) echo "(null)" ;; Port) printf "%s" "${MOCK_CUR_PORT}" ;; esac; }\n'
                'normalize_networksetup_enabled() { echo false; }\n'
                'persist_entry_progress() { if [ "$3" = "YES" ]; then RESTORED_FLAG=true; fi; return 0; }\n'
                'eval "$3"\n'
                'restore_owned_system_proxies\n'
            )
            self.assertEqual(run_bash(harness_curport, str(marker), "0", fn_restore).returncode, 0)
            self.assertEqual(run_bash(harness_curport, str(marker), "(null)", fn_restore).returncode, 1)

            # 6) build-pkg.sh:207 EXPECTED_PUBKEY_SHA256 (`if ! grep -Eq '^[0-9a-fA-F]{64}$' ...; then exit 2; fi`)
            bad_sha = subprocess.run(
                [BASH, str(MACOS_DIR / "build-pkg.sh"), "--arch", "arm64", "--validate-only", "--expected-pubkey-sha256", "not-a-hex"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )
            self.assertEqual(bad_sha.returncode, 2)
            self.assertIn(b"ERROR: --expected-pubkey-sha256 must be a 64-character hex string", bad_sha.stderr)

            ok_sha = subprocess.run(
                [BASH, str(MACOS_DIR / "build-pkg.sh"), "--arch", "arm64", "--validate-only", "--stage-dir", str(Path(tmp) / "missing-stage"), "--expected-pubkey-sha256", HEX64],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )
            self.assertIn(b"==> Verifying staged assets against", ok_sha.stdout)
            self.assertNotIn(b"must be a 64-character hex string", ok_sha.stderr)

    @unittest.skipUnless(sys.platform == "darwin", "requires macOS chmod +a ACLs")
    def test_07_real_macos_chmod_acl_end_to_end(self):
        tmp = tempfile.mkdtemp(prefix="cg-sc2337-acl-")
        try:
            clean_dir = Path(tmp) / "clean"
            deny_dir = Path(tmp) / "deny_only"
            allow_dir = Path(tmp) / "with_allow"
            for p in (clean_dir, deny_dir, allow_dir):
                p.mkdir()
            subprocess.run(["chmod", "+a", "everyone deny delete", str(deny_dir)], check=True)
            subprocess.run(["chmod", "+a", "everyone deny delete", str(allow_dir)], check=True)
            user = subprocess.check_output(["id", "-un"], text=True).strip()
            subprocess.run(["chmod", "+a", f"{user} allow read", str(allow_dir)], check=True)

            for script_name in ("preinstall", "postinstall", "uninstall.sh"):
                fns = "\n\n".join(
                    extract_function(script_name, fn)
                    for fn in ("inspect_extended_acl_lines", "check_no_allow_acl", "check_no_extended_acl")
                )
                with self.subTest(script=script_name):
                    self.assertEqual(run_bash('set -euo pipefail; eval "$1"; check_no_allow_acl "$2"; check_no_extended_acl "$2"', fns, str(clean_dir)).returncode, 0)
                    self.assertEqual(run_bash('set -euo pipefail; eval "$1"; check_no_allow_acl "$2"', fns, str(deny_dir)).returncode, 0)
                    r_de = run_bash('set -euo pipefail; eval "$1"; check_no_extended_acl "$2"', fns, str(deny_dir))
                    self.assertEqual(r_de.returncode, 1)
                    self.assertIn(b"unexpected extended ACL entry", r_de.stderr)
                    r_aa = run_bash('set -euo pipefail; eval "$1"; check_no_allow_acl "$2"', fns, str(allow_dir))
                    self.assertEqual(r_aa.returncode, 1)
                    self.assertIn(b"unexpected allow ACL entry", r_aa.stderr)
                    r_ae = run_bash('set -euo pipefail; eval "$1"; check_no_extended_acl "$2"', fns, str(allow_dir))
                    self.assertEqual(r_ae.returncode, 1)
                    self.assertIn(b"unexpected extended ACL entry", r_ae.stderr)
        finally:
            subprocess.run(["chmod", "-RN", tmp], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
