"""Run rendered installer scripts against a disposable tree as an ordinary user."""

from pathlib import Path
import re
import shlex
import sys


def main():
    source, output, base, shims = map(Path, sys.argv[1:])
    replacements = {
        f'verify_root_dir_component "{path}"': f'verify_root_dir_component "{base}{path}"'
        for path in ("/Applications", "/Library", "/private/var", "/private")
    }
    replacements.update({
        path: f"{base}{path}"
        for path in (
            "/Library/Application Support", "/Library/Logs", "/Library/LaunchDaemons",
            "/Library/PrivilegedHelperTools", "/Applications/Claude Guard.app", "/private/var/run",
        )
    })
    replacements.update({
        "/usr/bin/id": "fake_id",
        "/usr/bin/stat": "fake_stat",
        "/bin/ls": "fake_ls",
        "/usr/sbin/pkgutil": "fake_pkgutil",
        "/usr/sbin/lsof": "/usr/bin/false",
        "-exec chown": "-exec /usr/bin/true",
    })
    pattern = re.compile("|".join(re.escape(key) for key in sorted(replacements, key=len, reverse=True)))
    text = pattern.sub(lambda match: replacements[match[0]], source.read_text(encoding="utf-8"))
    state = shlex.quote(str(base / "Library/LaunchDaemons/.bootstrapped"))
    preamble = f"""
source {shlex.quote(str(shims))}
fake_id() {{
    if [ "${{1:-}}" = "-u" ]; then printf '0\\n'; return 0; fi
    /usr/bin/id "$@"
}}
chown() {{ :; }}
install() {{
    local -a args=()
    while [ "$#" -gt 0 ]; do
        case "$1" in
            -o|-g) shift 2 ;;
            *) args+=("$1"); shift ;;
        esac
    done
    command install "${{args[@]}}"
}}
launchctl() {{
    case "$*" in
        'print system/com.claudeguard.service') [ -f {state} ] ;;
        'print system/com.team.claude-guard') return 1 ;;
        'bootout system/com.claudeguard.service') rm -f {state} ;;
        'bootout system/com.team.claude-guard'|'enable system/com.claudeguard.service') ;;
        'bootstrap system '*) printf 'reloaded\\n' > {state} ;;
        *) echo "unexpected launchctl arguments: $*" >&2; return 1 ;;
    esac
}}
dscacheutil() {{ :; }}
killall() {{ :; }}
networksetup() {{ echo "unexpected networksetup invocation" >&2; return 1; }}
"""
    output.write_text(text.replace("set -euo pipefail\n", "set -euo pipefail\n" + preamble, 1),
                      encoding="utf-8")


if __name__ == "__main__":
    main()
