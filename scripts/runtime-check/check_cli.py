"""Actual administrator CLI and non-starting daemon CLI, temporary inputs only."""
import base64
import json
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import uuid

from common import ROOT, build, check, emit, environment


def main():
    checks = []
    try:
        binaries = build()
        with tempfile.TemporaryDirectory(prefix="cg-rc-cli-") as raw:
            folder = Path(raw).resolve()
            def cli(*args):
                return subprocess.run([str(binaries / "teamkey-gen"), *map(str, args)],
                                      cwd=folder, env=environment(), capture_output=True, text=True, timeout=10)
            private, public, sealed = [folder / x for x in ("signing.fixture", "public.fixture", "sealed.fixture")]
            result = cli("keygen", "--private-out", private, "--public-out", public)
            checks.append(check("F-0001", "合法 keygen 命令退出成功", 0, result.returncode))
            if result.returncode:
                return emit(checks)
            checks.append(check("F-0001", "keygen 创建可解码密钥并输出相同公钥", [0, 32, 32, True],
                [result.returncode, len(base64.b64decode(private.read_text())),
                 len(base64.b64decode(public.read_text())), result.stdout.strip() == public.read_text().strip()]))
            before = private.read_bytes()
            denied = cli("keygen", "--private-out", private)
            checks.append(check("F-0001", "未传 force 拒绝覆盖并保留原私钥", [1, True, "0o600"],
                [denied.returncode, private.read_bytes() == before, oct(stat.S_IMODE(private.stat().st_mode))]))
            unique = str(uuid.uuid4())
            reality = base64.urlsafe_b64encode(bytes(range(32))).decode().rstrip("=")
            token = "synthetic-probe-token"
            issue = ["issue", "--private-key", private, "--output", sealed,
                     "--member-name", "runtime-fixture", "--issued-at", "2026-12-01T08:00:00Z",
                     "--dns-profile", "global", "--relay-server", "203.0.113.24", "--uuid", unique,
                     "--reality-public-key", reality, "--short-id", "deadcafe",
                     "--expected-exit-ip", "198.51.100.24", "--probe-url",
                     "https://probe.example.test/ip?token=" + token]
            strict = cli(*issue)
            checks.append(check("F-0002", "默认策略拒绝文档 IP 且不写凭证", [1, False],
                                [strict.returncode, sealed.exists()]))
            issued = cli(*issue, "--allow-doc-ips")
            checks.append(check("F-0002", "合法 issue 命令退出成功", 0, issued.returncode))
            if issued.returncode:
                return emit(checks)
            envelope = json.loads(sealed.read_text())
            checks.append(check("F-0002", "显式离线策略签发加密签名容器及 0600", [0, ["ciphertext", "nonce", "signature", "v"], 1, "0o600"],
                [issued.returncode, sorted(envelope), envelope["v"], oct(stat.S_IMODE(sealed.stat().st_mode))]))
            verify = ["verify", "--public-key-file", public, "--input", sealed, "--allow-doc-ips"]
            result = cli(*verify)
            checks.append(check("F-0003", "合法 verify 命令退出成功", 0, result.returncode))
            if result.returncode:
                return emit(checks)
            summary = json.loads(result.stdout)
            checks.append(check("F-0003", "verify 返回独立夹具元数据", [0, "runtime-fixture", "global", "198.51.100.24", ["probe.example.test"]],
                [result.returncode, summary.get("member_name"), summary.get("dns_profile"), summary.get("expected_exit_ip"), summary.get("probe_hosts")]))
            checks.append(check("F-0003", "verify 摘要与容器不回显合成敏感字段", True,
                all(x not in result.stdout + sealed.read_text() for x in (unique, reality, token, "deadcafe"))))
            second_public = folder / "other-public.fixture"
            cli("keygen", "--private-out", folder / "other-private.fixture", "--public-out", second_public)
            wrong = cli("verify", "--public-key-file", second_public, "--input", sealed, "--allow-doc-ips")
            checks.append(check("F-0003", "不匹配签发公钥拒绝验签", [1, True],
                                [wrong.returncode, "signature verification failed" in wrong.stderr]))
            # A regular invalid container, not an exploit or resource exhaustion sample.
            sealed.write_text("{}")
            invalid = cli(*verify)
            checks.append(check("F-0003", "缺少容器字段拒绝且无成功摘要", [1, ""], [invalid.returncode, invalid.stdout]))
            result = subprocess.run([str(binaries / "claude-guard-service"), "--mihomo-bin", "relative",
                "--mihomo-sha256", "0" * 64, "--geoip-sha256", "0" * 64,
                "--data-dir", str(folder), "--runtime-yaml", str(folder / "runtime.fixture"),
                "--teamkey-path", str(folder / "absent.fixture"), "--endpoint", str(folder / "service.sock")],
                cwd=folder, env=environment(), capture_output=True, text=True, timeout=10)
            checks.append(check("F-0007", "daemon 拒绝相对内核路径且不绑定 IPC", [1, True, False],
                [result.returncode, "mihomo binary path must be absolute" in result.stdout + result.stderr,
                 (folder / "service.sock").exists()]))
        checks.append(check("F-0001", "临时签发目录已清理", False, folder.exists()))
        return emit(checks)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        return emit(checks, f"CLI 检查未完整执行：{type(exc).__name__}")


if __name__ == "__main__":
    sys.exit(main())
