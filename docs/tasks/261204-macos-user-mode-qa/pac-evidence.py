"""只读验收外部卷上的 R1、R2、R3 证据。Python 3 标准库。"""
import json
import plistlib
import sys
from pathlib import Path
from uuid import UUID

URL = "ProxyAutoConfigURLString"
BIT = "ProxyAutoConfigEnable"


def check(ok, message):
    if not ok:
        raise ValueError(message)


def equal(a, b):
    return plistlib.dumps(a) == plistlib.dumps(b)


def verify(folder, case):
    def plist(name):
        return plistlib.loads((folder / name).read_bytes())

    def text(name):
        return (folder / name).read_text().strip()

    sid = text("service.txt")
    UUID(sid)
    check(text("case.txt") == case and text("product.exit") == "0", "用例或退出码")
    orig = plist("original.plist")
    after = plist("after.plist")
    resets = sorted(folder.glob("reset-*/restored.plist"))
    check(bool(resets), "缺少还原点复验")
    for file in resets:
        check(equal(orig, plistlib.loads(file.read_bytes())), "还原点字典有差异")
        check((file.parent / "effective.txt").read_bytes() ==
              (folder / "original-effective.txt").read_bytes(), "还原点有效配置有差异")
    if case == "R1":
        check(equal(orig, after) and "无待恢复记录" in text("product.stdout"), "R1 字典或提示")
        check(text("after-effective.txt") == text("original-effective.txt"), "R1 有效设置有差异")
        return sid, None
    before_url = None if case == "R2" else "http://127.0.0.1:18786/original.pac"
    before = dict(orig)
    for key in (URL, BIT):
        before.pop(key, None)
    if before_url is not None:
        before.update({URL: before_url, BIT: 0})
    journal = json.loads(text("pending.json"))
    tx = journal["transactionID"]
    check(str(UUID(tx)) == tx, "事务 UUID")
    url = "http://127.0.0.1:18786/proxy.pac?tx=" + tx
    schema = dict(version=1, serviceID=sid, transactionID=tx,
                  before=dict(url=before_url, enabled=None if case == "R2" else 0),
                  installed=dict(url=url, enabled=1))
    check(json.dumps(journal, sort_keys=True) == json.dumps(schema, sort_keys=True), "记录 schema 或值")
    installed = dict(before)
    installed.update({URL: url, BIT: 1})
    for name, value in [("before.plist", before), ("after.plist", before),
                        ("installed.plist", installed), ("pre-call.plist", installed)]:
        check(equal(plist(name), value), name + " 键、类型或值有差异")
    check("原服务的 PAC 设置已恢复并读回" in text("product.stdout"), "恢复提示")
    check(url in text("installed-effective.txt") and "ProxyAutoConfigEnable : 1" in
          text("installed-effective.txt"), "未见生效的事务")
    check(url not in text("after-effective.txt") and "ProxyAutoConfigEnable : 1" not in
          text("after-effective.txt"), "本轮 PAC 仍有效")
    return sid, tx


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit("用法：python3 pac-evidence.py R1证据目录 R2证据目录 R3证据目录")
    rows = [verify(Path(p), "R" + str(i)) for i, p in enumerate(sys.argv[1:], 1)]
    check(len({sid for sid, _ in rows}) == 1, "三例服务 UUID 不同")
    check(rows[1][1] != rows[2][1], "两次写入复用事务")
    print("三例记录、原始字典类型与值、事务唯一性及还原点读回一致")
