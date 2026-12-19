"""Offline Swift dispatch replay. For integration, pass --packaged-readme FILE."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

MVP = Path(__file__).resolve().parents[2]
sys.dont_write_bytecode = True
sys.path.insert(0, str(MVP / "tests/build48"))
import Fence

DOC = (MVP / "README.md").read_bytes()
AGENT = (MVP / "cli/AgentCLI.swift").read_text()
DIAG = (MVP / "cli/Diagnostics40CLI.swift").read_text()
NOTICE = ("本版 CLI 不支持提权安装或卸载", "不存在", "可信纯空", "管理员", "独立核符",
          "稳定", "显式调用", "install.sh", "全新安装", "非空", "维护窗", "人工备份清理")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def docs(data):
    text = data.decode()
    for term in NOTICE:
        require(term in text, "missing README guidance: " + term)
    commands = [line for line in text.splitlines() if "install-helper" in line]
    require(commands == ['"<已核符安装件的绝对路径>/Contents/Resources/cli/install.sh" install-helper <控制台用户UID> --fresh-only'],
            "unexpected installation instructions")
    for stale in ("首次安装和卸载", "安装和卸载通过", "升级需先 stop", "重新安装", "卸载移除规则",
                  "系统授权框", "机主授权安装", "不再使用时"):
        require(stale not in text, "obsolete instructions: " + stale)
    require("不能证明来源或防止替换" in text, "missing path limitation")


def compare(path):
    require(path.is_file() and not path.is_symlink(), "expected a packaged regular file")
    data = path.read_bytes()
    actual, expected = sha256(data).hexdigest(), sha256(DOC).hexdigest()
    require(data == DOC and actual == expected, f"README mismatch: {actual} vs {expected}")
    docs(data)
    print(f"README identical bytes={len(data)} sourceSHA256={expected} packagedSHA256={actual}")


def part(source, start, end):
    i = source.index(start)
    return source[i:source.index(end, i)]


def fixture():
    # Freeze every byte outside the two approved edits against 12547fca.
    help_block = part(AGENT, "    static let helperNotice", "    // Lazy")
    rejection = part(AGENT, '        case "install-helper"', '        case "env"')
    header, body = rejection.split("\n", 1)
    other = AGENT.replace(help_block, "").replace(rejection, header + "\n")
    require(sha256(other.encode()).hexdigest() ==
            "b0fb436395d00388f67e5b2b73914da60f06c467f5beb7a7c05cdc6a5d1c234d",
            "changed CLI outside help/dispatch")
    require(body.strip() == 'done(false, ["error": helperNotice], code: 2)', "unexpected dispatch")
    diag = part(DIAG, "    static let help", "    static func requested")
    output = part(AGENT, "    static var json:", "    static func fail(")
    parse = part(AGENT, "        var argv = args.filter", '        if cmd == "__monitor"')
    dispatch = part(AGENT, "        switch cmd {", '        case "dns-check"')
    fallback = part(AGENT, '        default: done(false, ["error": help]', "    // Only unlink")
    # No production bridge or recorder. A call into the former bridge is
    # observable and fails even if it would otherwise look like a rejection.
    code = """
import Foundation
enum Diagnostics40CLI {
""" + diag + """
}
enum Fixture {
    typealias Object = [String: Any]
    static var osaCalls = 0
    static var installerCalls = 0
    static func fakeInstaller() { installerCalls += 1 }
    static func fakeOSA() { osaCalls += 1; fakeInstaller() }
    static func administer(_ action: String) -> Never {
        fakeOSA()
        done(false, ["error": "forbidden bridge"], code: 99)
    }
    static func finishCommand(_ ok: Bool) {
        fputs("osa=\\(osaCalls) installer=\\(installerCalls)\\n", stderr)
    }
    static func status() -> Object { ["fixture": "status"] }
""" + help_block + output + """
    static func run(_ args: [String]) -> Never {
""" + parse + dispatch + fallback + """
}
Fixture.run(Array(CommandLine.arguments.dropFirst()))
"""
    Fence.selftest()
    for fragment in (diag, help_block, output, parse, dispatch, fallback, code):
        Fence.check(fragment)
        require(not re.search(r'Process\b|Shell\.|URLSession|FileManager|FileHandle|Darwin\.|NSWorkspace|'
                              r'\b(?:system|exec\w*|popen|spawn|dlopen|fork|open|fopen)\s*\(|'
                              r'osascript|authorizationScript|/dev/|/bin/|/sbin/|#externalMacro', fragment),
                "unmocked execution boundary")
    print("Fence passed. Only help and legacy dispatch differ from 12547fca. No product bridge.")
    return code


def replay(root, mode):
    def run(args, rc):
        p = subprocess.run([root / "fixture", *args], cwd=root, capture_output=True, text=True,
                           env=dict(PATH="", HOME=str(root), TMPDIR=str(root)), timeout=10)
        require(p.returncode == rc and p.stderr == "osa=0 installer=0\n",
                (args, p.returncode, p.stderr))
        return p.stdout

    for command in ("install-helper", "uninstall-helper"):
        for args in ([command], [command, "--json"], ["--json", command]):
            obj = json.loads(run(args, 2))
            require(obj["ok"] is False and all(term in obj["error"] for term in NOTICE), obj)
        print(mode, command, "plain/json/leading-json exit=2 osascript=0 install.sh=0")
    help_text = run(["--help"], 0).strip()
    require(all(t in help_text for t in NOTICE) and "install-helper" not in help_text, help_text)
    require(all(t in help_text for t in ("start", "stop", "preflight", "--export-logs")), help_text)
    for args in ([], ["help"], ["-h"]):
        require(run(args, 0).strip() == help_text, args)
    require(json.loads(run(["--help", "--json"], 0)) == {"ok": True, "help": help_text}, "JSON help")
    for cmd in ("env", "preflight", "status"):
        require(json.loads(run([cmd, "--json"], 0)) == {"ok": True, "fixture": "status"}, cmd)
    require(json.loads(run(["unknown"], 2)) == {"ok": False, "error": help_text}, "unknown")
    print(mode, "help aliases, JSON, status/env/preflight and unknown passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--packaged-readme", type=Path, help="Contents/Resources/docs/README.md")
    args = parser.parse_args()
    docs(DOC)
    if args.packaged_readme:
        compare(args.packaged_readme)
        return
    code = fixture()
    with tempfile.TemporaryDirectory(prefix="cli50-") as tmp:
        root = Path(tmp)
        sample = root / "README.md"
        sample.write_bytes(DOC)
        print("Synthetic package comparison only")
        compare(sample)
        sample.write_bytes(DOC + b"\n")
        try:
            compare(sample)
        except ValueError as e:
            require("README mismatch" in str(e), e)
        else:
            raise ValueError("accepted changed README")
        print("One-byte README change rejected")
        (root / "main.swift").write_text(code)
        compiler = dict(os.environ, HOME=tmp, TMPDIR=tmp, CLANG_MODULE_CACHE_PATH=tmp + "/cache")
        for mode in ("-Onone", "-O"):
            subprocess.run(["swiftc", mode, "main.swift", "-o", "fixture"],
                           cwd=root, env=compiler, check=True)
            replay(root, mode)


if __name__ == "__main__":
    main()
