"""Offline build and JSON protocol; only synthetic values may enter checks."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]


def environment():
    env = dict(os.environ)
    for key in list(env):
        if key.lower().endswith("proxy") or key in ("MIHOMO_BIN", "CARGO_BUILD_TARGET"):
            env.pop(key, None)
    env.update(CARGO_NET_OFFLINE="true", CARGO_TERM_COLOR="never")
    return env


def emit(checks=(), reason=""):
    checks = list(checks)
    status = ("FAIL" if any(c["passed"] is False for c in checks) else
              "UNVERIFIED" if reason or not checks or any(c["passed"] is None for c in checks) else "PASS")
    print(json.dumps(dict(status=status, checks=checks, reason=reason), ensure_ascii=False))
    return {"PASS": 0, "FAIL": 1, "UNVERIFIED": 2}[status]


def check(feature, name, expected, actual):
    return dict(feature=feature, name=name, passed=expected == actual, expected=expected, actual=actual)


def build(fixture=False):
    if os.name != "posix" or sys.platform not in ("darwin", "linux"):
        raise RuntimeError("仅支持 macOS/Linux POSIX；Windows helper 不启动进程")
    if os.geteuid() == 0:
        raise RuntimeError("本检查只允许普通用户运行")
    if not shutil.which("cargo"):
        raise RuntimeError("缺少 Cargo；不会联网安装")
    args = ["cargo", "build", "--offline", "--locked"]
    if fixture:
        args += ["--manifest-path", "scripts/runtime-check/fixture/Cargo.toml"]
    else:
        args += ["-p", "teamkey-gen", "-p", "guard-service", "--bins"]
    # Each build checks current sources. No prebuilt product binary is trusted.
    env = environment()
    env["CARGO_TARGET_DIR"] = str(ROOT / "target/runtime-check")
    result = subprocess.run(args, cwd=ROOT, env=env, capture_output=True, text=True, timeout=180)
    if result.returncode:
        # Compiler errors contain source locations, never fixture credentials.
        sys.stderr.write(result.stderr[-6000:])
        raise RuntimeError(f"离线构建失败，退出码 {result.returncode}；功能未执行")
    return ROOT / "target/runtime-check/debug"
