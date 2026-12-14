"""macOS smoke tests. Redirect every privileged write into a private fixture."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

app = Path(os.environ.get("MVP_APP", Path.home() / "Downloads/ClaudeGuardMVP-0.3.1/ClaudeGuardMVP.app"))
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
for function in ("host_route_check", "install_host_route", "ensure_gateway_route", "verify_host_routes"):
    marker = "\n" + function + "() {"
    start = source_start.index(marker)
    end = source_start.index("\n}", start) + 2
    assert source_start[start:end] in payload, f"stale CLI helper function: {function}"
assert "scoped only" not in payload
assert ". ./start-body" in (cli / "session.sh").read_text()
print("packaged CLI route functions match 0.2.11 source")

assert b"0.3.1" in run(tool, "--help")
for command in ("status", "env", "preflight", "selftest"):
    check(command)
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
        '"/usr/bin/sudo"', '"/usr/bin/false"'))
    fake = root / "smoke"
    run("swiftc", "-parse-as-library", main, agent, "-o", fake)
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
    start = ("/bin/bash", "-p", session, "start", str(os.getuid()))
    run(*start)
    with config.open("a") as f:
        f.write("\n# changed\n")
    run(*start, success=False)
    key.write_text("{}")
    run(*start, success=False)
    run(*start[:-1], "0", success=False)
    run(*start[:3], "stop", str(os.getuid()))
    print("admin command JSON, signed runtime comparison, tampering and console rejection passed")
