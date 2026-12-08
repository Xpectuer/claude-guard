#!/usr/bin/env python3
"""Validate the supplied guest originals for this incident. Never accesses system preferences."""
from pathlib import Path
import hashlib
import json
import plistlib
import sys
import uuid
import zipfile

path = Path(sys.argv[1])
if hashlib.sha256(path.read_bytes()).hexdigest() != "01f57be3a1923629d118aed455065e792b6f0b18cf385d337146fec2371a69a7":
    raise SystemExit("输入不是本案冻结原件")
with zipfile.ZipFile(path) as z:
    def read(name):
        return z.read("r2-clean2-" + name)
    before = plistlib.loads(read("prepare-journal.raw.plist"))
    after = plistlib.loads(read("external-after-journal.raw.plist"))
    assert set(before) == set(after) and [k for k in before if before[k] != after[k]] == ["observed"]
    assert before["phase"] == "handoff-intent" and before["commitAttempts"] == before["applyAttempts"] == 0
    assert before["uuid"] == "D160E75A-2574-45D6-8028-4866B1928452"
    assert before["generation"] == "81453E5B-0675-48C1-A742-207D5CB20600"
    base = before["before"]
    latest = after["observed"]
    keys = ["HTTPEnable", "HTTPSEnable", "SOCKSEnable", "ProxyAutoConfigEnable"]
    expected = plistlib.loads(plistlib.dumps(base))
    for group in (expected["persistent"]["value"], expected["systemEffective"], expected["systemEffective"]["__SCOPED__"]["en0"]):
        for key in keys:
            assert key not in group
            group[key] = 0
    assert plistlib.dumps(latest,sort_keys=True) == plistlib.dumps(expected,sort_keys=True)
    logs = read("writer-commits.txt").decode()
    for pid, instant in zip([783,806,808,810],["55.921","55.994","56.064","56.146"]):
        assert f"networksetup({pid})" in logs
        assert any(f"10:51:{instant}" in line and "SCPreferences() commit:" in line for line in logs.splitlines())
    assert "w/no changes" in logs and "networksetup(813)" in logs
    observed = read("login-writer-inventory.txt").decode().splitlines()[0]
    ids = json.loads(read("urls.json"))
    assert len(set(ids.values())) == len(ids) == 2
    print("登录期间，另一个程序改动了这个网络服务的系统代理。Guard 已暂停接管。")
    print("Ethernet",before["uuid"],"采证读回 UTC",observed,"。R2 未记录 Guard 首次察觉时刻。")
    for key in keys: print(key,"缺席 → 数值 0")
    print("持久组、系统生效及 en0 作用域均有上述差异。服务 State 组仍缺席。")
    print("SCHelper 日志四次成功 commit 的 UTC 时间为 2026-12-06 18:51:55.921、55.994、56.064、56.146。")
    print("已证工具 /usr/sbin/networksetup 经 SCHelper 写入；发起者未知。FlClash 同期启动仅构成时间关联。")
    print("generation",after["generation"],"phase",after["phase"],"commit=0 apply=0；仅 observed 变化。")
    for kind in ["control","bypass"]:
        key = str(uuid.UUID(ids[kind]))
        received = [json.loads(s) for s in read(kind + "-origin.jsonl").splitlines()]
        assert len(received) == 1 and received[0]["role"] == "origin" and received[0]["path"] == "/probe/"+key
        print(kind,key,received[0]["at"],"origin 收件")
    print("本代未开始接管会话。此例签登录期外部写回与 Guard 零写，主动恢复另验。")
