"""在取证端复核普通轮的正向凭据；其余情况交现场判定，不自动归类。"""
import plistlib
import sys
from pathlib import Path
from uuid import UUID


def require(ok, why):
    if not ok:
        raise ValueError(why)


def review(e):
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
    require(val("ui.txt") == "no" and val("exit.txt") == "0" and
            not val("stdout") and not val("stderr") and not val("read-error.txt"),
            "有提示、非零退出、诊断输出或读回失败，转人工判定")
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
    expected = dict(before, ProxyAutoConfigURLString=marker)
    require(equal(after, expected) or equal(after, dict(expected, ProxyAutoConfigEnable=1)),
            "实际 URL、启用位类型/值或无关字段不符合预期")
    resets = sorted(e.glob("reset-*/restored.plist"))
    require(resets and all(equal(before, load(p)) and
            (p.parent / "effective.txt").read_bytes() == (e / "original-effective.txt").read_bytes()
            for p in resets), "缺复位证据或复位后有差异")
    UUID(val("service.txt"))
    UUID(val("volume.txt"))
    return "standard-write-verified"


if __name__ == "__main__":
    try:
        print(review(Path(sys.argv[1])))
    except (ValueError, OSError, IndexError) as err:
        sys.exit(str(err))
