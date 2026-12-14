"""macOS smoke tests. Redirect every privileged write into a private fixture."""
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile
import time

app = Path(os.environ.get("MVP_APP", Path.home() / "Downloads/ClaudeGuardMVP-0.3.5/ClaudeGuardMVP.app"))
resources = app / "Contents/Resources"
cli = resources / "cli"
tool = cli / "claude-guard-mvp"


def run(*args, success=True):
    p = subprocess.run(args, capture_output=True, timeout=90)
    if (p.returncode == 0) != success:
        raise AssertionError(f"{Path(args[0]).name} unexpected status {p.returncode}")
    return p.stdout


def check(*args, success=True):
    result = json.loads(run(tool, *args, "--json", success=success))
    assert result["ok"] is success
    return result


# Route tests exercise the shared script. Check that the installed CLI payload
# contains exactly those functions, even when testing a previously built ZIP.
source_start = (Path(__file__).resolve().parents[1] / "app/Resources/start-mihomo.sh").read_text()
payload = (cli / "start-body").read_text()
for function in ("host_route_check", "install_host_route", "ensure_gateway_route", "verify_host_routes",
                 "verify_ipv6", "destroy_tun"):
    marker = "\n" + function + "() {"
    start = source_start.index(marker)
    end = source_start.index("\n}", start) + 2
    assert source_start[start:end] in payload, f"stale CLI helper function: {function}"
assert "for prefix in ::/1 8000::/1" in payload and payload.count("\nverify_ipv6\n") == 2
for body in (payload, (cli / "stop-body").read_text()):
    assert 'for half6 in ::/1 8000::/1' in body and 'inet6 fdca:6a75:6172::1 -alias' in body
assert "scoped only" not in payload
assert ". ./start-body" in (cli / "session.sh").read_text()
print("packaged CLI route functions match shared route source")

assert b"0.3.5" in run(tool, "--help")
for command in ("status", "env", "preflight", "selftest"):
    result = check(command)
    if command != "selftest":
        assert set(result["ipv6Reject"]) == {"2606:4700::1111", "2607:6bc0::10", "8000::1"}
        assert isinstance(result["ipv6Monitor"], bool)
check("logs", "--tail", "5")
check("logs", "--tail", "-1", success=False)
check("import-teamkey", "/dev/null", success=False)
for cmd in ("start", "stop"):
    run(cli / (cmd + "-helper"), "unexpected", success=False)
    assert "chown " not in (cli / (cmd + "-body")).read_text()
    if not Path("/Library/Application Support/ClaudeGuardMVP/helper").exists():
        assert "install-helper" in check(cmd, success=False)["error"]
print("CLI JSON, selftest, missing authorization and argument rejection passed")

with tempfile.TemporaryDirectory() as temp:
    root = Path(temp)
    base = root / "Application Support/ClaudeGuardMVP"
    base.parent.mkdir()
    rules = root / "sudoers.d"
    dest = base / "helper"
    rule = rules / "claudeguard-mvp"
    src = root / "console user's CLI $test"
    shutil.copytree(cli, src)
    for file in ("mihomo", "admin.pub"):
        shutil.copyfile(resources / file, root / file)
    script = (cli / "install.sh").read_text()
    assert "install -o root -g wheel -m 755" in script
    assert "chmod 440" in script
    source = Path(__file__).resolve().parents[1]
    swift = (source / "cli/AgentCLI.swift").read_text()
    apple = swift.split('static let authorizationScript = """', 1)[1].split('"""', 1)[0]
    assert "do shell script shellCommand with administrator privileges" in apple
    run("/usr/bin/osacompile", "-o", root / "auth.scpt", "-e", apple)
    assert "SUDO_UID" not in script
    uid = str(os.getuid())
    owner = f"{uid}:{root.stat().st_gid}:"
    assert "sudo -n -u" in script and "! -w" in script
    probe = script[script.index('  sudo -n -u'):script.index('\nelse\n  [[ ! -e "$rule"')]
    probe_body = probe.split("-p -c '", 1)[1].split("' check", 1)[0]
    run("/bin/bash", "-p", "-c", probe_body, "check", "/bin/bash")
    run("/bin/bash", "-p", "-c", probe_body, "check", root, success=False)
    script = (script.replace("/Library/Application Support/ClaudeGuardMVP", str(base))
              .replace("/etc/sudoers.d", str(rules))
              .replace("$EUID == 0", "$EUID != 0")
              .replace('$(stat -f %u "$1")" == 0', '$(stat -f %u "$1")" == "$EUID"')
              .replace("0:0:", owner)
              .replace("-o root -g wheel", "")
              .replace('chown root:wheel ', ': ')
              .replace("visudo -cf /etc/sudoers", 'test ! -f "$base/fail"')
              .replace('sudo -n -l -U "$user"', 'cat "$rule"')
              .replace(probe, '  test ! -f "$base/writable"'))
    assert "/etc/" not in script and "/Library/" not in script and "sudo -n" not in script
    stub = src / "install.sh"
    stub.write_text(script)
    install = ("/bin/bash", "-p", stub, "install-helper", uid)
    uninstall = (*install[:-2], "uninstall-helper", uid)
    assert subprocess.run([*install[:-1], "0"], capture_output=True).returncode == 41
    assert not base.exists()
    run(*install)
    run("/usr/sbin/visudo", "-cf", rule)
    text = rule.read_text()
    assert text.count(' ""') == 2 and "NOPASSWD: ALL" not in text
    assert text.startswith(os.getlogin() + " ALL=(root) NOPASSWD: NOSETENV: ")
    assert rule.stat().st_mode & 0o777 == 0o440
    for name in ("start-helper", "stop-helper", "mihomo"):
        assert (dest / name).stat().st_mode & 0o777 == 0o755
        assert str(dest / name) in text.replace("\\ ", " ") or name == "mihomo"
    (dest / "sentinel").touch()
    (base / "fail").touch()
    for args in (install, uninstall):
        run(*args, success=False)
        assert rule.read_text() == text and (dest / "sentinel").exists()
    (base / "fail").unlink()
    run(*uninstall)
    assert not rule.exists() and not dest.exists()
    (base / "fail").touch()
    run(*install, success=False)
    assert not rule.exists() and not dest.exists()
    print("visudo, mode bits, upgrade/uninstall/fresh rollback passed")

    # Exercise the real Swift entry points with a private public-key path,
    # dummy sudo and inert start/stop bodies. Never invoke a real helper.
    main = root / "main.swift"
    main.write_text((source / "app/main.swift").read_text().replace(
        "/Library/Application Support/ClaudeGuardMVP/helper/admin.pub", str(root / "admin.pub")))
    agent = root / "AgentCLI.swift"
    agent.write_text((source / "cli/AgentCLI.swift").read_text().replace(
        '"/usr/bin/sudo"', '"/usr/bin/false"').replace(
        "/Library/Application Support/ClaudeGuardMVP", str(base)))
    # Isolate the runtime, route observations, proxy switches and stop action.
    runtime = root / "client"
    runtime.mkdir()
    network = root / "networksetup"
    network.write_text("""#!/bin/sh
cd "$(dirname "$0")"
case "$1" in
  -listallnetworkservices) echo services; echo Wi-Fi ;;
  -getwebproxy)
    if test -f disabled; then echo 'Enabled: No'; else echo 'Enabled: Yes'; fi
    echo 'Server: 127.0.0.1'
    if test -f drift; then echo 'Port: 7891'; else echo 'Port: 7890'; fi ;;
  -setwebproxystate)
    if test "$3" = on; then rm -f disabled; else touch disabled; fi ;;
  -get*) echo 'Enabled: No' ;;
  *) exit 1 ;;
esac
""")
    network.chmod(0o700)
    main.write_text(main.read_text().replace(
        'FileManager.default.homeDirectoryForCurrentUser\n        .appendingPathComponent("Library/Application Support/ClaudeGuardMVP", isDirectory: true)',
        f'URL(fileURLWithPath: "{runtime}")').replace(
        'static var networksetup = "/usr/sbin/networksetup"', f'static var networksetup = "{network}"').replace(
        'static func tunInterface() -> String? {', 'static func tunInterface() -> String? { return AgentCLI.read("tun.name")\n').replace(
        'static func ipv6Lookup(_ ip: String) -> String {',
        'static func ipv6Lookup(_ ip: String) -> String { return AgentCLI.exists(AgentCLI.base.appendingPathComponent("lost")) ? "" : "interface: utun13\\nflags: <UP,REJECT>"\n'))
    assert f'static var networksetup = "{network}"' in main.read_text()
    assert f'static let runtimeDir: URL = URL(fileURLWithPath: "{runtime}")' in main.read_text()
    # Simulate the fixed root helpers and network observations only. The real
    # wrapper, start/stop state machine, user launchd job and probes' decisions
    # run in separate processes as they will on the Air.
    sudo = root / "fake-sudo"
    sudo.write_text("""#!/bin/bash
set -eu
[[ "$1" == -n && "$2" == -- ]] || exit 1
exec "$3"
""")
    sudo.chmod(0o700)
    session_dir = base / "session"
    start_stub = src / "start-helper"
    stop_stub = src / "stop-helper"
    start_stub.write_text("""#!/bin/bash
set -eu
cd "$(dirname "$0")/../session"
echo "$$-$(date +%s)" > session-id
cat > routes-owned <<END
session: $(cat session-id)
tun: utun13
iface: en0
via: 10.26.0.1
target: 223.5.5.5
target: 119.29.29.29
target: 140.235.96.213
half: 64.0.0.0/2
half: 128.0.0.0/1
END
echo utun13 > tun.name
echo '[TCP] claude.ai:443 match DomainSuffix using PROXY' > mihomo.log
""")
    stop_stub.write_text("""#!/bin/bash
set -eu
cd "$(dirname "$0")/../session"
echo stop > ../called
for file in tun.name routes-owned; do
  if [[ -f "$file" ]]; then unlink "$file"; fi
done
""")
    main.write_text(main.read_text().replace(
        'static func current() -> SystemProxyState {', 'static func current() -> SystemProxyState { return SystemProxyState()\n').replace(
        'static func defaultInterface() -> String? {', 'static func defaultInterface() -> String? { return "en0"\n').replace(
        'static func runningPIDs() -> [Int32] {', 'static func runningPIDs() -> [Int32] { return []\n').replace(
        'static func explicitHalfRoutes() -> [HalfRoute] {', '''static func explicitHalfRoutes() -> [HalfRoute] {
        var testRoutes: [HalfRoute] = []
        if AgentCLI.read("tun.name") != nil {
            testRoutes = [HalfRoute(net: "64.0.0.0/2", iface: "utun13"),
                          HalfRoute(net: "128.0.0.0/1", iface: "utun13")]
        }
        if AgentCLI.exists(AgentCLI.base.appendingPathComponent("foreign")) {
            testRoutes.append(HalfRoute(net: "64.0.0.0/2", iface: "en0"))
        }
        return testRoutes
''').replace(
        'static func routeInterface(_ ip: String) -> String? {', '''static func routeInterface(_ ip: String) -> String? {
        return AgentCLI.read("tun.name") != nil && ["1.1.1.1","64.1.1.1","128.1.1.1"].contains(ip) ? "utun13" : "en0"
''').replace(
        'static func fetch(_ urlString: String, timeout: TimeInterval = 8) async -> String? {',
        'static func fetch(_ urlString: String, timeout: TimeInterval = 8) async -> String? { return urlString.contains("claude.ai") ? "ip=163.61.199.95\\nloc=SG" : "163.61.199.95"\n'))
    agent.write_text(agent.read_text().replace(
        'static var running: Int32? {', 'static var running: Int32? { return read("tun.name") == nil ? nil : 1234\n').replace(
        '"/usr/bin/false"', '"' + str(sudo) + '"').replace(
        'Env.resources.appendingPathComponent("cli/" + file)', 'executable.deletingLastPathComponent().appendingPathComponent(file)').replace(
        '        var key = preferences', """
        if cmd == "test-off" {
            let saved = ProxySwitches.snapshot()!
            try! JSONEncoder().encode(saved).write(to: backup)
            done(saved.apply(enabled: false))
        }
        if cmd == "test-restore" { done(restore()) }
        var key = preferences"""))
    # Run the actual osascript bridge without requesting real privileges.
    # Test both argv quoting and a cancelled authorization with stdin closed.
    bridge = agent.read_text().replace(
        'Env.resources.appendingPathComponent("cli/install.sh")',
        'URL(fileURLWithPath: "' + str(stub) + '")').replace(
        "do shell script shellCommand with administrator privileges",
        'if (system attribute "MVP_TEST_CANCEL") is "yes" then error number -128\n'
        '                do shell script shellCommand')
    assert "with administrator privileges" not in bridge and str(stub) in bridge
    agent.write_text(bridge)
    fake = src / "guard-cli"
    run("swiftc", "-parse-as-library", "-D", "AGENT_CLI", main, agent, "-o", fake)
    log = base / "session/mihomo.log"
    log.parent.mkdir()
    log.write_text("[UDP] private-data --> claude.ai:443 match DomainSuffix(claude.ai) using PROXY\n"
                   "[TCP] private-data --> claude.ai:443 match Match using DIRECT\n")
    events = json.loads(run(fake, "--mvp-cli", "logs", "--tail", "2", "--json"))["mihomo.log"]
    assert events == ["[UDP] claude.ai DomainSuffix PROXY", "[TCP] claude.ai DIRECT"]
    log.unlink()
    run(fake, "--mvp-cli", "test-off")
    assert (root / "disabled").exists()
    (root / "drift").touch()
    run(fake, "--mvp-cli", "test-restore", success=False)
    assert (runtime / "cli-proxy.json").exists()
    (root / "drift").unlink()
    run(fake, "--mvp-cli", "test-restore")
    assert not (runtime / "cli-proxy.json").exists()
    print("redacted CLI log preserves UDP/TCP and rule selection")
    (base / "fail").unlink()
    def administer(action, expected=None, cancel=False):
        p = subprocess.run([fake, "--mvp-cli", action, "--json"], stdin=subprocess.DEVNULL,
                           capture_output=True, timeout=20,
                           env=dict(os.environ, MVP_TEST_CANCEL="yes" if cancel else "no"))
        obj = json.loads(p.stdout)
        assert (p.returncode == 0) == obj["ok"] == (expected is None), obj
        if expected:
            assert (obj["stage"], obj["code"]) == expected, obj
        else:
            assert obj["verified"] and obj["installed"] == (action == "install-helper")
    administer("install-helper", ("cancelled", -128), cancel=True)
    assert not rule.exists() and not dest.exists()
    stub.write_text(script.replace("step=40", "step=40\nsleep 0.5"))
    started = time.monotonic()
    administer("install-helper")
    assert time.monotonic() - started >= 0.5
    stub.write_text(script)
    administer("uninstall-helper", ("cancelled", -128), cancel=True)
    assert rule.exists() and dest.exists()
    for flag, failure in [("writable", ("access", 51)), ("fail", ("sudoers", 52))]:
        (base / flag).touch()
        administer("install-helper", failure)
        assert rule.read_text() == text and dest.exists()
        (base / flag).unlink()
    admin_bad_mode = script.replace('chmod 440 "$tmp"', 'chmod 640 "$tmp"')
    stub.write_text(admin_bad_mode)
    administer("install-helper", ("rule-mode", 50))
    bad_helper = script.replace('  step=49', '  step=49\n  chmod 775 "$dest/start-helper"')
    assert bad_helper != script
    stub.write_text(bad_helper)
    administer("install-helper", ("helper-mode", 49))
    stub.write_text(script.replace('visudo -cf "$tmp"', 'false'))
    administer("install-helper", ("rule-syntax", 47))
    stub.write_text(script)
    def command(*args, success=True):
        proc = subprocess.run([src / "claude-guard-mvp", *args, "--json"], stdin=subprocess.DEVNULL,
                              capture_output=True, timeout=40, start_new_session=True)
        result = json.loads(proc.stdout)
        assert (proc.returncode == 0) == result["ok"] == success, result
        return result

    def no_foreign(result):
        assert not any("外来路由" in w for w in result["warnings"]), result

    def gui_pids():
        return subprocess.run(["/usr/bin/pgrep", "-x", "ClaudeGuardMVP"], capture_output=True).stdout

    foreign = base / "foreign"
    record = session_dir / "routes-owned"
    original_gui = gui_pids()
    foreign.touch()
    blocked = command("start", success=False)
    assert any("en0" in w for w in blocked["warnings"]) and not record.exists()
    foreign.unlink()
    for lose in (False, True):
        try:
            started = command("start")
            no_foreign(started)
            assert started["ipv6Monitor"] and started["monitorChecks"] >= 2
            assert started["claudeTraceSG"] and started["exitIP"] == "163.61.199.95"
            assert started["tun"] == "utun13" and all(started["ipv6Reject"].values())
            time.sleep(2)
            status = command("status")
            no_foreign(status)
            assert status["ipv6Monitor"] and status["monitorPid"] == started["monitorPid"]
            assert gui_pids() == original_gui
            assert "[TCP] claude.ai DomainSuffix PROXY" in command("logs")["mihomo.log"]
            if not lose:
                foreign.touch()
                alerts = [w for w in command("status")["warnings"] if "外来路由" in w]
                assert len(alerts) == 1 and "en0" in alerts[0], alerts
                foreign.unlink()
                original = record.read_text()
                record.write_text(original.replace("half: 64.0.0.0/2", ""))
                assert any("64.0.0.0/2" in w for w in command("status")["warnings"])
                record.write_text(original)
                time.sleep(4)
                assert command("status")["monitorChecks"] > started["monitorChecks"]
                stopped = command("stop")
                assert stopped["proxyRestored"] and not stopped["ipv6Monitor"]
            else:
                (base / "lost").touch()
                for _ in range(100):
                    if not (runtime / "cli-proxy.json").exists():
                        break
                    time.sleep(0.1)
                assert (base / "called").read_text().strip() == "stop"
            assert not record.exists() and not (root / "disabled").exists()
            assert not (runtime / "cli-proxy.json").exists()
            final = command("status")
            assert not final["ipv6Monitor"] and not final["mihomo"] and final["tun"] is None
            assert all(route["interface"] == "en0" for route in final["routes"].values())
            assert gui_pids() == original_gui
            (base / "called").unlink()
        finally:
            sid = session_dir / "session-id"
            if sid.exists():
                job = f"gui/{os.getuid()}/com.claudeguard.mvp.ipv6.{sid.read_text().strip()}"
                if subprocess.run(["/bin/launchctl", "print", job], capture_output=True).returncode == 0:
                    run("/bin/launchctl", "bootout", job)
                    raise AssertionError("monitor job survived stop")
    print("isolated start/status/logs/stop, launchd heartbeat, foreign routes, GUI exclusion and IPv6 rollback passed")
    administer("uninstall-helper")
    assert not rule.exists() and not dest.exists()
    print("osascript no-TTY install/uninstall, cancellation, modes, access and visudo diagnostics passed")
    run("swiftc", "-parse-as-library", "-D", "VERIFY_ONLY", main, "-o", src / "verify-runtime")
    (src / "account").write_text(os.getlogin())
    (src / "start-body").write_text('test -s "$RUNTIME_DIR/runtime.yaml"\n')
    (src / "stop-body").write_text("exit 0\n")
    session = src / "session.sh"
    fixture = (session.read_text().replace("/Library/Application Support/ClaudeGuardMVP", str(base), 1)
               .replace('RES="$base/helper"', 'RES=' + shlex.quote(str(src)))
               .replace('home=$(dscl . -read "/Users/$CONSOLE_USER" NFSHomeDirectory | cut -d\' \' -f2-)', 'home="' + str(root) + '"')
               .replace('sudo -n -u "$CONSOLE_USER" -- ', '')
               .replace('$(stat -f %u "$RUNTIME_DIR")" == 0', '$(stat -f %u "$RUNTIME_DIR")" == "$EUID"'))
    assert 'sudo ' not in fixture and 'dscl ' not in fixture
    session.write_text(fixture)
    data = root / "Library/Application Support/ClaudeGuardMVP"
    data.mkdir(parents=True)
    key = data / "cli-input.teamkey"
    shutil.copyfile(Path.home() / ".claude-guard-admin/dist/ClaudeGuard-jiaye.teamkey", key)
    config = data / "runtime.yaml"
    run(app / "Contents/MacOS/ClaudeGuardMVP", "--gen-tun-config", config, key)
    yaml = config.read_text()
    assert "    udp: true" in yaml and "    udp: false" not in yaml
    assert "QUIC:" in yaml and "log-level: debug" in yaml
    rules = ["IP-CIDR6,::/0,REJECT,no-resolve", "DOMAIN-SUFFIX,claude.ai,PROXY", "IP-CIDR,160.79.104.0/23,PROXY,no-resolve",
             "AND,((IP-CIDR,117.131.35.214/32,no-resolve),(DST-PORT,80/443),(NOT,((DOMAIN-REGEX,.+)))),PROXY",
             "MATCH,DIRECT"]
    offsets = [yaml.index(rule) for rule in rules]
    assert offsets == sorted(offsets)
    start = ("/bin/bash", "-p", session, "start", str(os.getuid()))
    run(*start)
    config.write_text(yaml.replace("    udp: true", "    udp: false"))
    run(*start, success=False)
    config.write_text(yaml)
    print("UDP, rule order and signed verifier rejection of stale UDP-off runtime passed")
    with config.open("a") as f:
        f.write("\n# changed\n")
    run(*start, success=False)
    key.write_text("{}")
    run(*start, success=False)
    run(*start[:-1], "0", success=False)
    run(*start[:3], "stop", str(os.getuid()))
    print("admin command JSON, signed runtime comparison, tampering and console rejection passed")
