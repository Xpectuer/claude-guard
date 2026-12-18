#!/usr/bin/env python3
"""Build 44 L1. Run with python3 -B mvp/tests/build44/Boundary.py [--self-test].

Only Git and source reads. Compare the working tree (including untracked files)
with build 43. Lexical tripwires complement the Swift decision/replay tests,
not a proof of data flow, indirect calls or arbitrary Swift semantics.
"""
import argparse
from collections import Counter
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[3]
BASE = "17a20cfef2fe385d209439b5adff69434f7ac036"
APP = "mvp/app/"
MAIN = APP + "main.swift"
PLIST = APP + "Info.plist"
PRODUCT = {APP + name for name in (
    "main.swift", "Diagnostics40.swift", "Diagnostics40Runtime.swift",
    "Diagnostics40Recorder.swift", "Info.plist",
)}


def git(*args):
    return subprocess.check_output(["git", "-C", str(ROOT), *args]).decode()


def check_scope():
    paths = git("diff", "--no-ext-diff", "--no-renames", "--name-only", "-z", BASE, "--")
    paths += git("ls-files", "-z", "--others", "--exclude-standard")
    for path in filter(None, paths.split("\0")):
        if path not in PRODUCT and not path.startswith("mvp/tests/build44/"):
            raise ValueError("超出允许范围 " + path)
    for path in PRODUCT:
        source = ROOT / path
        if source.is_symlink() or not source.is_file():
            raise ValueError("产品文件缺失或为链接 " + path)


# Keep strings (including literal whitespace) in call signatures. Tokenize
# interpolations as code so a call inside a diagnostic is visible as well.
TOKEN = re.compile(r'\s+|//[^\n]*|/\*|#*"""|#*"|\w+|\S')
COMMENT = re.compile(r"/\*|\*/")


def tokens(source):
    result = []
    pos = 0
    depth = 0
    strings = []
    while pos < len(source):
        match = TOKEN.match(source, pos)
        word, pos = match.group(), match.end()
        if word.isspace() or word.startswith("//"):
            continue
        if word == "/*":
            level = 1
            while level:
                marker = COMMENT.search(source, pos)
                if not marker:
                    raise ValueError("未闭合注释")
                level += 1 if marker.group() == "/*" else -1
                pos = marker.end()
            continue
        if word.endswith('"'):
            delimiter = word[::-1]
            escape = "\\" + word.rstrip('"')
        else:
            result.append(word)
            if word == "(":
                depth += 1
            if word != ")":
                continue
            depth -= 1
            if not strings or strings[-1][0] != depth:
                continue
            _, delimiter, escape = strings.pop()
        start = pos
        while True:
            if pos >= len(source):
                raise ValueError("未闭合字符串")
            if source.startswith(delimiter, pos):
                result.append('"' + source[start:pos] + '"')
                pos += len(delimiter)
                break
            if source.startswith(escape, pos):
                pos += len(escape)
                if source.startswith("(", pos):
                    result.append('"' + source[start:pos] + '"')
                    strings.append((depth, delimiter, escape))
                    break
            pos += 1
    if strings or depth:
        raise ValueError("未闭合插值或括号")
    return result


def locate(words, fragment):
    part = tokens(fragment)
    for i, word in enumerate(words):
        if word == part[0] and words[i:i + len(part)] == part:
            return i
    raise ValueError("缺少守卫 " + fragment)


def end(words, start):
    opening = words[start]
    closing = {"(": ")", "{": "}", "[": "]"}[opening]
    depth = 0
    for i in range(start, len(words)):
        depth += (words[i] == opening) - (words[i] == closing)
        if not depth:
            return i + 1
    raise ValueError("未闭合 " + opening)


def block(words, declaration):
    start = locate(words, declaration)
    return words[start:end(words, words.index("{", start))]


# Match balanced arguments, not lines or just the number of invocations.
# lstat and other read-only file metadata queries deliberately stay outside.
SENSITIVE = re.compile(
    r"Process|NSTask|NSAppleScript|run|runAsAdmin|launch|launchAndReturnError|"
    r"executeAndReturnError|system|popen|exec\w*|posix_spawn\w*|fork|kill|terminate|"
    r"Authorization\w*|SMJobBless|SMAppService|registerAndReturnError|"
    r"sleep|usleep|nanosleep|wait|waitUntilExit|waitpid|waitUntilDate|asyncAfter|scheduledTimer|Timer|"
    r"schedule|makeTimerSource|poll|yield|"
    r"write|writeLine|writeRuntime|pwrite|fwrite|open|openat|fopen|creat|"
    r"mkdirat|mkdir|unlinkat|unlink|rename\w*|remove|chmod|fchmod|chown|"
    r"ftruncate|truncate|fsync|symlink|link|rmdir|setenv|unsetenv|"
    r"createDirectory|createFile|removeItem|replaceItemAt|moveItem|copyItem|"
    r"setAttributes|set|setValue|synchronize|disable|disableSystemProxy|"
    r"SC\w*(?:Set|Commit|Apply|Remove)\w*|CFPreferencesSet\w*|"
    r"set\w*Proxy\w*|cleanupBeforeQuit|pgrep|verifyIPv6Session|verifyObserved"
)


def effects(words):
    seen = Counter()
    for i, word in enumerate(words):
        if word in ("executableURL", "launchPath", "arguments", "environment") and words[i+1:i+2] == ["="]:
            value = i + 2
            stop = end(words, value) if words[value] == "[" else value + 1
            if words[stop:stop+1] == ["("]:
                stop = end(words, stop)
            while words[stop:stop+1] == ["."]:
                stop += 2
            if words[stop:stop+1] in (["+"], ["?"], ["["]):
                raise ValueError("启动参数附加表达式 " + word)
            seen[tuple(words[i-2:stop])] += 1
        if word.startswith('"-set') or word in ("setter", "O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC"):
            seen[(word,)] += 1
        if not SENSITIVE.fullmatch(word) or words[i-1] == "func":
            continue
        # Swift collections also have remove(at:) and remove(forKey:).
        if word == "remove" and words[i-1] == "." and words[i-2] not in ("Darwin", "Glibc"):
            continue
        if words[i+1:i+2] == ["("]:
            start = i - 2 if words[i-1] == "." else i
            seen[tuple(words[start:end(words, i+1)])] += 1
    return seen


def calls(words, name):
    return sum(w == name and words[i-1] != "func" and words[i+1:i+2] == ["("]
               for i, w in enumerate(words))


def check_main(old, new):
    for declaration in ("enum Env", "enum Shell", "struct SystemProxyState",
                        "enum SystemProxyControl", "func inspectProxy",
                        "func observeProtection", "func rejectsIPv6"):
        if block(old, declaration) != block(new, declaration):
            raise ValueError("原有边界变化 " + declaration)
    connect = block(new, "func connectObserved")
    for guard in ("guard let tk = teamKey, teamKeyStatus.isUsable else",
                  "if TunProbe.cliSessionRunning()", "if let foreign = TunProbe.foreignHalfRoutes().first",
                  "if let conflict = TunProbe.conflictingTun()",
                  "guard let phys = ConfigBuilder.validInterface(TunProbe.defaultInterface()) else",
                  "proxyState = Self.inspectProxy() guard proxyState == .off else"):
        branch = block(connect, guard + " {")
        if branch[-2] != "return":
            raise ValueError("预检未阻止连接 " + guard)

    for name in ("disconnect", "disconnectObserved", "connect", "connectObserved",
                 "ipv6Failure", "ipv6Rejected", "saveDiagnostics"):
        if calls(new, name) > calls(old, name):
            raise ValueError("新增调用 " + name)

    targets = locate(old, "static let ipv6Targets = [")
    locate(new, " ".join(old[targets:end(old, targets + 4)]))
    watch = block(new, "func verifyObserved")
    generation = "guard !Task.isCancelled, gen == sessionGeneration, phase.isConnected else {"
    stale = block(watch, generation)
    if stale[-3:] != ["return", "false", "}"]:
        raise ValueError("失效代次未停止监护")
    decision = locate(watch, "observation?.decision(.watch, .monitorUnconfirmed)")
    # Diagnostics may precede the decision and the request may carry its
    # origin. No intervening statement or conditional on the rollback path.
    save = decision + len(tokens("observation?.decision(.watch, .monitorUnconfirmed)"))
    if watch[save:save+2] != ["saveDiagnostics", "("]:
        raise ValueError("失证后未立即保存诊断")
    rollback = end(watch, save + 1)
    if watch[rollback:rollback+3] != ["await", "disconnect", "("]:
        raise ValueError("保存诊断后未立即断开")
    request = watch[rollback:end(watch, rollback + 2)]
    locate(request, "rollbackReason: why")
    # The result can be a local or a field of an extracted sample.
    binding = locate(watch, "if let why =")
    brace = watch.index("{", binding)
    if not re.fullmatch(r"\w+(?:\.\w+)*", "".join(watch[binding+4:brace])):
        raise ValueError("失证分支附加条件")
    branch = watch[binding:end(watch, brace)]
    # A detached closure may explicitly return the extracted sample. Only
    # inspect control flow in the enclosing method, not that closure.
    depth = 0
    for word in watch[:locate(watch, generation)]:
        if depth == 1 and word in ("if", "guard", "return", "switch"):
            raise ValueError("取样前新增条件或提前退出")
        depth += (word == "{") - (word == "}")
    gap = watch[locate(watch, generation) + len(stale):binding]
    if depth != 1 or set(gap) & {"guard", "return", "if", "switch", "{", "}"}:
        raise ValueError("失证前新增分支或提前退出")
    locate(branch, "observation?.decision(.watch, .monitorUnconfirmed)")
    if branch[-3:] != ["return", "false", "}"]:
        raise ValueError("首次失证后必须退出监护")
    for body in (watch, block(new, "func verifyIPv6Session"),
                 block(new, "func disconnectObserved"), block(new, "func disconnect")):
        if set(body) & {"while", "repeat", "continue", "for", "retry"}:
            raise ValueError("监护或回滚新增循环或重试")
    prefix = branch[branch.index("{")+1:branch.index("monitorUnconfirmed")]
    if set(prefix) & {"if", "guard", "switch", "return", "await", "else", "catch", "defer", "Task"}:
        raise ValueError("首次失证被二次判定或等待")
    probe = block(new, "func ipv6Failure")
    if set(probe) & {"while", "repeat", "continue", "retry"} or probe.count("for") > 1:
        raise ValueError("IPv6 监护新增重试")
    if "return" not in probe or any(probe[i:i+2] == ["return", "nil"]
                                    for i in range(len(probe) - 3)):
        raise ValueError("IPv6 首次失证被改为成功")
    if watch.count("disconnect") != 1 or watch.count("await") != 2:
        raise ValueError("监护必须单次取样并立即回滚")


def check_product(path, before, after):
    if path == PLIST:
        if after not in (before, before.replace("<string>43</string>", "<string>44</string>")):
            raise ValueError("Info.plist 仅允许构建号 43 → 44")
        return
    old, new = tokens(before), tokens(after)
    left, right = effects(old), effects(new)
    if left != right:
        change = next(iter((right - left) or (left - right)))
        raise ValueError(f"{path} 系统调用或参数变化 {' '.join(change[:12])}")
    if path == MAIN:
        check_main(old, new)


def self_test(base):
    """Mutate only in memory. The working tree is still checked separately."""
    decision = "observation?.decision(.watch, .monitorUnconfirmed)"
    rollback = "await disconnect(rollbackReason: why)"
    admin = "Shell.runAsAdmin(script: Env.stopScript)"
    good = base.replace(rollback, "await disconnect(rollbackReason: why, source: .monitor)")
    good = good.replace(decision, "observation?.record(sample)\n            " + decision)
    good = good.replace("if let why = failure {", "if let why = sample.failure {")
    good = good.replace("let failure = await Task.detached {",
                        "let sample = await Task.detached { return")
    good += """
    enum Extracted {
        static func parse(_ result: CommandResult) -> Bool { result.status == 0 }
        static func read(_ path: String) { var info = stat(); _ = lstat(path, &info) }
    }
    // Task.sleep(nanoseconds: 1)
    """
    check_product(MAIN, base, good)
    cases = [
        (admin, "Shell.runAsAdmin(\n script: Env.startScript\n)"),
        (admin, admin + "\n" + admin),
        ("proc.arguments = [\"-d\"", "proc.arguments = [\"-x\""),
        ("5_000_000_000", "6_000_000_000"),
        ('return "IPv6 防护缺少 MVP TUN"', "return nil"),
        ("guard proxyState == .off else", "guard proxyState != .on else"),
        ("socksfirewallproxy, autoproxyurl", "socksfirewallproxy"),
        ("if let why = failure {", "if let why = failure, attempts > 2 {"),
        (decision, "guard confirmed else { return true }\n" + decision),
        (decision, "/* " + decision + " */"),
        (decision, decision + "\nif retry { return true }"),
        (rollback, "try? await Task.sleep(for: .seconds(1))\n" + rollback),
        (rollback, "if confirmed { " + rollback + " }"),
        (rollback, "return false // " + rollback),
        (rollback, rollback + "\n" + rollback),
        (decision, "while retry { pollAgain() }\n" + decision),
        (decision, "_ = TunProbe.ipv6Failure()\n" + decision),
        (decision, "SystemProxyControl.disable()\n" + decision),
        (decision, "SCPreferencesSetValue(p, k, v)\n" + decision),
        (decision, "try bytes.write(to: url)\n" + decision),
        (decision, "let p = Process()\n" + decision),
    ]
    for needle, replacement in cases:
        if needle not in base:
            raise ValueError("自测缺少基线片段 " + needle)
        try:
            check_product(MAIN, base, base.replace(needle, replacement, 1))
        except ValueError:
            continue
        raise ValueError("负控漏检 " + replacement)
    print(f"内存自测通过，允许只读与诊断变更，拦截 {len(cases)} 个负例")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    check_scope()
    for path in sorted(PRODUCT):
        before = git("show", f"{BASE}:{path}")
        check_product(path, before, (ROOT / path).read_text(encoding="utf-8"))
        if args.self_test and path == MAIN:
            self_test(before)
    print(f"Build 44 L1 通过，基线 {BASE[:7]}")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        raise SystemExit(f"Build 44 L1 失败 — {error}")
