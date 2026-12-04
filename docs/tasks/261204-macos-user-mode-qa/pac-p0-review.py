"""在取证端复核普通轮的正向凭据；其余情况交现场判定，不自动归类。"""
import argparse
import plistlib
import sys
from pathlib import Path
from uuid import UUID


def require(ok, why):
    if not ok:
        raise ValueError(why)


def review(e, classify=False):
    def val(name):
        return (e / name).read_text().strip()

    def load(name):
        with (e / name).open("rb") as f:
            return plistlib.load(f)

    def equal(a, b):
        return plistlib.dumps(a) == plistlib.dumps(b)

    require(val("role.txt") == "standard" and val("uid.txt").isdigit() and
            int(val("uid.txt")) > 0 and val("admin-group.txt") == "user is not a member of the group",
            "需要原生普通账户证据")
    code = int(val("exit.txt"))
    require(val("completion.txt") == "exited" and
            val("child-status.txt") == "exit=" + str(code) and 0 <= code <= 255 and
            not val("read-error.txt"), "未验：未正常结束或读回失败")
    sid = val("service.txt")
    for n in ("services.txt", "pre-services.txt"):
        matches = [line.split()[0] for line in val(n).splitlines()
                   if line.split()[1:] == ["Guard-QA"]]
        require(matches == [sid], "服务不唯一或 UUID 不匹配")
    for n in ("start.txt", "end.txt", "ssh.txt", "identity.txt", "local-account.txt",
              "point.txt", "macos.txt", "fixture.sha256", "none.txt",
              "original-effective.txt", "after-effective.txt"):
        require(val(n), "缺少 " + n)
    before, after = load("original.plist"), load("after.plist")
    marker = val("marker.txt")
    tx = str(UUID(marker.split("tx=")[-1]))
    require(marker == "http://127.0.0.1:18786/proxy.pac?tx=" + tx and
            before.get("ProxyAutoConfigURLString") != marker, "标记无效")
    require(val("command.txt") == "/usr/sbin/networksetup -setautoproxyurl Guard-QA " + marker,
            "命令不符")
    require(equal(before, load("pre.plist")), "调用前基线改变")
    if code:
        stderr = val("stderr")
        message = stderr.lower().rstrip(".")
        if message.startswith("** error: "):
            message = message[len("** error: "):]
        # 仅接受整条含义明确的诊断；未识别文本由 QA 逐字复核，保留原始文件。
        if equal(before, after) and message in {
                "administrator authorization is required", "administrator privileges are required",
                "you must be an administrator to run this tool"}:
            result = "需管理员授权"
        elif equal(before, after) and message in {
                "writing proxy settings is prohibited by policy",
                "proxy settings are locked by policy"}:
            result = "不可写（明确策略限制）"
        else:
            result = "未验（错误原因不明确、未识别或有部分变更）"
        diagnostic = f"{result}，exit={code}，stderr={stderr!r}"
        if classify:
            return diagnostic
        raise ValueError(diagnostic)
    require(not val("stderr") and not val("stdout"), "未验：零退出仍有诊断输出，请核对原文")
    expected = dict(before, ProxyAutoConfigURLString=marker)
    require(equal(after, expected) or equal(after, dict(expected, ProxyAutoConfigEnable=1)),
            "实际 URL、启用位类型/值或无关字段不符合预期")
    if classify:
        return "可写"
    resets = sorted(e.glob("reset-*/restored.plist"))
    require(resets and all(equal(before, load(p)) and
            (p.parent / "effective.txt").read_bytes() == (e / "original-effective.txt").read_bytes()
            for p in resets), "缺复位证据或复位后有差异")
    UUID(val("service.txt"))
    UUID(val("volume.txt"))
    return "standard-write-verified"


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--classify", action="store_true")
    parser.add_argument("evidence", type=Path)
    args = parser.parse_args()
    try:
        print(review(args.evidence, args.classify))
    except (ValueError, OSError, IndexError) as err:
        sys.exit("未验，未签发凭据：" + str(err))
