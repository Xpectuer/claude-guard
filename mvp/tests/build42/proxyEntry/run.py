"""Compile only the entry point, dispatch and proxy cases against inert spies."""
from pathlib import Path
from shutil import copy
from subprocess import run
from tempfile import TemporaryDirectory

here = Path(__file__).resolve().parent
mvp = here.parents[2]
source = (mvp / "app/main.swift").read_text()


def section(start, stop):
    begin = source.index(start)
    return source[begin:source.index(stop, begin)]


# Omit the unrelated internal cases. Trap any dispatch to one of them.
swift = ((here / "Fixture.swift").read_text()
         + section("private func isProxyOption(", '        case "--gen-tun-config":')
         + section('        case "--proxy-off":', '        case "--claude-trace-test":')
         + '''
        default: fatalError("internal command")
        }
    }
}
#endif
'''
         + section("#if !MENU036_TEST\n@main", "        let app = NSApplication.shared")
         + '''
        print("activate")
        #endif
    }
}
#endif
''')
for forbidden in ("Shell.", "Process(", "FileManager", "NSApplication", "URLSession", "networksetup"):
    if forbidden in swift:
        raise RuntimeError(forbidden)

warning = "关闭后不会自动恢复。如需开启，请前往系统设置或对应软件"
unsupported = "不支持恢复系统代理。如需开启，请前往系统设置或对应软件"
status, off, restore = "--proxy-status", "--proxy-off", "--proxy-restore"
marker = "--mvp-cli"


def check(binary, args, code=2, lines=(), state="on"):
    global count
    result = run([binary, *args], capture_output=True, text=True,
                 env={"STATE": state, "PATH": "/usr/bin:/bin", "MVP_APP": str(tmp / "absent")})
    actual = result.returncode, result.stdout.splitlines(), result.stderr
    forwarded = [marker, *args] if binary == wrapper else []
    expected = code, list(lines), "".join(value + "\0" for value in forwarded)
    if actual != expected:
        raise AssertionError((binary.name, args, state, actual, expected))
    count += 1


with TemporaryDirectory() as directory:
    tmp = Path(directory)
    wrapper = tmp / "claude-guard-mvp"
    copy(mvp / "cli" / wrapper.name, wrapper)
    wrapper.chmod(0o700)
    fixture = tmp / "Entry.swift"
    fixture.write_text(swift)
    cli, gui = tmp / "entry", tmp / "gui"
    # Capture each argument including empty strings, then exec the same Swift fixture.
    spy = tmp / "guard-cli"
    spy.write_text("""#!/bin/bash
printf '%s\\0' "$@" >&2
exec "${0%/*}/entry" "$@"
""")
    spy.chmod(0o700)
    for opt in ("-Onone", "-O"):
        count = 0
        for target, flags in ((cli, ["-D", "AGENT_CLI"]), (gui, [])):
            run(["swiftc", opt, "-parse-as-library", "-module-cache-path", tmp / "cache",
                 *flags, fixture, "-o", target], check=True)

        for binary, prefix in ((cli, []), (cli, [marker]), (wrapper, [])):
            for state in ("off", "on", "unknown"):
                failed = int(state == "unknown")
                check(binary, prefix + [status], failed, ["inspect", state], state)
                check(binary, prefix + [off], failed,
                      [warning, "disable", "FAIL: unverified" if failed else "off"], state)
            check(binary, prefix + [restore], 1, [unsupported])
            for flag in (status, off, restore):
                check(gui, prefix + [flag])
                for mixed in ([flag, flag], [flag, off], [status, flag], [flag, "--json"],
                              ["--json", flag], ["start", flag], ["start", "--teamkey", flag],
                              [flag, ""], ["--selftest", flag], [flag, "--export-logs"]):
                    # The wrapper itself rejects malformed exports before exec.
                    if binary == wrapper and "--export-logs" in mixed:
                        continue
                    check(binary, prefix + mixed)
                    check(gui, prefix + mixed)

        for args in ([], ["--help"], ["--export-logs", "--output", "/a b"],
                     ["start", "--teamkey", "a b"], ["selftest"]):
            lines = ['agent [' + ', '.join(f'"{arg}"' for arg in args) + ']']
            check(cli, [marker, *args], 0, lines)
            check(wrapper, args, 0, lines)
        for arg in ("--env", "--claude-trace-test", "--gen-tun-config", "--proxy-off=1"):
            check(cli, [arg])
        check(cli, [])
        check(cli, ["--selftest"], 0, ["selftest /fixture"])
        check(cli, ["--selftest", "a b"], 0, ["selftest a b"])
        check(gui, [], 0, ["activate"])
        print(f"PASS {opt} cases={count}", flush=True)
