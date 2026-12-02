"""Thin adapter for independent Rust fixtures; native failures never become PASS."""
import json
import subprocess
import sys
import tempfile

from common import ROOT, build, emit, environment


def main():
    suite = sys.argv[1] if len(sys.argv) == 2 else ""
    if suite not in ("compiler", "ipc", "network"):
        return emit(reason="指定 compiler、ipc 或 network")
    try:
        binary = build(fixture=True) / "runtime-check-fixture"
        with tempfile.TemporaryDirectory(prefix="cg-rc-fixture-") as folder:
            # Parent owns fixture cleanup even when the native checker fails.
            result = subprocess.run([str(binary), suite, folder], cwd=ROOT, env=environment(),
                                    capture_output=True, text=True, timeout=60)
            if result.stderr:
                sys.stderr.write(result.stderr[-4000:].replace(folder, "<fixture-dir>"))
            if result.returncode not in (0, 1, 2):
                return emit(reason=f"Rust fixture 非协议退出 {result.returncode}；未将崩溃算作功能失败或通过")
            data = json.loads(result.stdout)
            expected_code = {"PASS": 0, "FAIL": 1, "UNVERIFIED": 2}.get(data.get("status"))
            if expected_code != result.returncode:
                return emit(reason="Rust fixture 状态和退出码不一致")
            print(json.dumps(data, ensure_ascii=False))
            return result.returncode
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        return emit(reason=f"Rust 检查未完整执行：{type(exc).__name__}")


if __name__ == "__main__":
    sys.exit(main())
