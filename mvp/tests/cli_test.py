"""macOS smoke tests. Redirect every privileged write into a private fixture."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time

app = Path(os.environ.get("MVP_APP", Path.home() / "Downloads/ClaudeGuardMVP-0.3.3/ClaudeGuardMVP.app"))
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

assert b"0.3.3" in run(tool, "--help")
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
    src = root / "cli"
    shutil.copytree(cli, src)
    for file in ("mihomo", "admin.pub"):
        shutil.copyfile(resources / file, root / file)
    script = (cli / "install.sh").read_text()
    assert "install -o root -g wheel -m 755" in script
    assert "chmod 440" in script
    script = (script.replace("/Library/Application Support/ClaudeGuardMVP", str(base))
              .replace("/etc/sudoers.d", str(rules))
              .replace("$EUID == 0", "$EUID != 0")
              .replace('$(stat -f %u "$1")" == 0', '$(stat -f %u "$1")" == "$EUID"')
              .replace("$SUDO_UID", "$EUID")
              .replace("-o root -g wheel", "")
              .replace('chown root:wheel "$tmp"', ':')
              .replace("visudo -cf /etc/sudoers", 'test ! -f "$base/fail"')
              .replace('sudo -l -U "$user"', 'cat "$rule"'))
    assert "/etc/" not in script and "/Library/" not in script
    stub = src / "install.sh"
    stub.write_text(script)
    install = ("/bin/bash", "-p", stub, "install-helper")
    uninstall = (*install[:-1], "uninstall-helper")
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
    source = Path(__file__).resolve().parents[1]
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
        'static func tunInterface() -> String? {', 'static func tunInterface() -> String? { return "utun13"\n').replace(
        'static func ipv6Lookup(_ ip: String) -> String {',
        'static func ipv6Lookup(_ ip: String) -> String { return AgentCLI.exists(AgentCLI.base.appendingPathComponent("lost")) ? "" : "interface: utun13\\nflags: <UP,REJECT>"\n'))
    assert f'static var networksetup = "{network}"' in main.read_text()
    assert f'static let runtimeDir: URL = URL(fileURLWithPath: "{runtime}")' in main.read_text()
    agent.write_text(agent.read_text().replace(
        'static var running: Int32? {', 'static var running: Int32? { return 1234\n').replace(
        'static func helper(_ action: String) -> CommandResult {',
        'static func helper(_ action: String) -> CommandResult { try! Data(action.utf8).write(to: base.appendingPathComponent("called")); return CommandResult(status: 0, output: "")\n return ').replace(
        '        var key = UserDefaults', """
        if cmd == "test-watch" { done(launchMonitor()) }
        if cmd == "test-off" {
            let saved = ProxySwitches.snapshot()!
            try! JSONEncoder().encode(saved).write(to: backup)
            done(saved.apply(enabled: false))
        }
        if cmd == "test-restore" { done(restore()) }
        var key = UserDefaults"""))
    fake = root / "smoke"
    run("swiftc", "-parse-as-library", main, agent, "-o", fake)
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
    run(fake, "--mvp-cli", "test-off")
    record = log.parent / "routes-owned"
    record.write_text("session: 101-202\n")
    (log.parent / "tun.name").write_text("utun13")
    run(fake, "--mvp-cli", "test-watch")
    try:
        time.sleep(5.5)
        assert not (base / "called").exists()
        (base / "lost").touch()
        for _ in range(80):
            if not (runtime / "cli-proxy.json").exists():
                break
            time.sleep(0.1)
        assert (base / "called").read_text() == "stop"
        assert not (root / "disabled").exists() and not (runtime / "cli-proxy.json").exists()
        print("5s monitor, automatic stop, proxy endpoint readback and backup retry passed")
    finally:
        record.unlink(missing_ok=True)
        (log.parent / "tun.name").unlink(missing_ok=True)
    print("redacted CLI log preserves UDP/TCP and rule selection")
    for action in ("install-helper", "uninstall-helper"):
        assert not json.loads(run(fake, "--mvp-cli", action, "--json", success=False))["ok"]
    run("swiftc", "-parse-as-library", "-D", "VERIFY_ONLY", main, "-o", src / "verify-runtime")
    (src / "account").write_text(os.getlogin())
    (src / "start-body").write_text('test -s "$RUNTIME_DIR/runtime.yaml"\n')
    (src / "stop-body").write_text("exit 0\n")
    session = src / "session.sh"
    fixture = (session.read_text().replace("/Library/Application Support/ClaudeGuardMVP", str(base), 1)
               .replace('RES="$base/helper"', 'RES="' + str(src) + '"')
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
