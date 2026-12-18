"""Probe real mihomo with local SOCKS5 UDP + OpenSSL QUIC Initial, without TUN."""
import os
from pathlib import Path
import re
import socket
import struct
import subprocess
import sys
import tempfile
import time

APP = Path(sys.argv[1]).resolve()
CORE = APP.parents[1] / "Resources/mihomo"
LOCAL = "127.0.0.1"


def initial(domain="claude.ai"):
    with socket.socket(type=socket.SOCK_DGRAM) as capture:
        capture.bind((LOCAL, 0))
        capture.settimeout(3)
        args = [os.getenv("OPENSSL", "/opt/homebrew/opt/openssl/bin/openssl"),
                "s_client", "-quic", "-alpn", "h3", "-servername", domain,
                "-connect", f"{LOCAL}:{capture.getsockname()[1]}"]
        with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL) as proc:
            try:
                return capture.recv(4096)
            finally:
                proc.terminate()


def send(port, ip, payload, dest=443, live=False):
    with socket.create_connection((LOCAL, port), timeout=2) as control, \
            socket.socket(type=socket.SOCK_DGRAM) as udp:
        control.sendall(bytes.fromhex("050100"))
        assert control.recv(2) == bytes.fromhex("0500")
        control.sendall(bytes.fromhex("05030001000000000000"))
        reply = control.recv(10, socket.MSG_WAITALL)
        assert reply[:4] == bytes.fromhex("05000001")
        addr = (LOCAL, int.from_bytes(reply[-2:], "big"))
        address = (b"\x04" + socket.inet_pton(socket.AF_INET6, ip) if ":" in ip
                   else b"\x01" + socket.inet_aton(ip))
        udp.sendto(bytes(3) + address
                   + struct.pack("!H", dest) + payload, addr)
        if live:
            udp.settimeout(6)
            reply = udp.recv(4096)
            assert reply[:3] == bytes(3)
            end = {1: 10, 4: 22}[reply[3]]
            assert reply[end-2:end] == struct.pack("!H", dest)
            packet = reply[end:]
            assert packet[0] & 0xc0 == 0xc0 and packet[1:5] == payload[1:5]
            # Server Initial destination CID must equal the client source CID.
            offset = 6 + payload[5]
            assert packet[5:6 + packet[5]] == payload[offset:offset + 1 + payload[offset]]
            print("PASS live QUIC response bytes:", len(packet))
        time.sleep(0.5)


def run(enabled, live=False):
    with tempfile.TemporaryDirectory() as tmp, socket.socket() as stub:
        stub.bind((LOCAL, 0))
        with socket.socket() as pick:
            pick.bind((LOCAL, 0))
            port = pick.getsockname()[1]
        cfg = Path(tmp) / "test.yaml"
        subprocess.run([APP, "--gen-test-config", cfg, str(port)], check=True,
                       stdout=subprocess.DEVNULL)
        text = cfg.read_text()
        assert "udp: true" in text and "MATCH,DIRECT" in text
        if not live:
            # Keep the real VLESS adapter but point it at a loopback sink.
            text = re.sub(r'(?m)^    server: .*$', '    server: 127.0.0.1', text)
            text = re.sub(r'(?m)^    port: .*$', f'    port: {stub.getsockname()[1]}', text)
            assert "    server: 127.0.0.1" in text
        if not enabled:
            text = text.replace("udp: true", "udp: false")
        else:
            # Unmatched public-IP probes must never leave this test.
            text = text.replace("MATCH,DIRECT", "MATCH,REJECT")
        if not live:
            text = "hosts:\n  claude.ai: 127.0.0.2\n" + text.replace("log-level: info", "log-level: debug")
        cfg.write_text(text)
        log = Path(tmp) / "core.log"
        with log.open("wb") as output, subprocess.Popen(
                [CORE, "-d", tmp, "-f", cfg], stdout=output, stderr=output) as core:
            try:
                for _ in range(50):
                    try:
                        with socket.create_connection((LOCAL, port), timeout=0.1):
                            break
                    except OSError:
                        time.sleep(0.05)
                if live:
                    send(port, "160.79.104.10", initial(), live=True)
                    v6 = "2607:6bc0::10"
                    for target in ["https://claude.ai", f"http://[{v6}]"]:
                        result = subprocess.run(["/usr/bin/curl", "-q", "-sv", "--max-time", "15",
                            "--noproxy", "", "--socks5", f"{LOCAL}:{port}",
                            "--resolve", f"claude.ai:443:[{v6}]", "-H", "Host: claude.ai",
                            target + "/cdn-cgi/trace"], capture_output=True)
                        assert b"2607:6bc0::10" in result.stderr and b"locally resolved" in result.stderr
                        body = result.stdout.splitlines()
                        assert b"h=claude.ai" in body
                        assert result.returncode == 0 and b"ip=198.51.100.218" in body and b"loc=SG" in body
                        print("PASS IPv6 mixed", target, "-> 198.51.100.218 SG")
                    send(port, v6, initial(), live=True)
                else:
                    send(port, "127.0.0.2", initial())
                if enabled and not live:
                    send(port, "2607:6bc0::10", b"unknown")
                    send(port, "160.79.104.10", b"unknown")
                    send(port, "117.131.35.214", b"unknown")
                    send(port, "117.131.35.214", b"unknown", 8443)
                    send(port, "117.131.35.214", initial("other.example.org"))
                    # The loopback port is deliberately bound but not listening.
                    # The VLESS dial error after 5s includes the chosen rule.
                    time.sleep(6)
            finally:
                core.terminate()
        rows = log.read_text()
        if live:
            for proto, port, count in [("UDP", 443, 2), ("TCP", 443, 1), ("TCP", 80, 1)]:
                suffix = f" --> claude.ai:{port} match DomainSuffix(claude.ai) using PROXY"
                assert sum(f"[{proto}]" in row and suffix in row for row in rows.splitlines()) >= count
                print("PASS live", proto, port, "DomainSuffix(claude.ai) using PROXY")
            return
        assert "success, replace domain []-->[claude.ai]" in rows
        if not enabled:
            assert "PROXY UDP is not supported" in rows
            assert "claude.ai:443 match Match using DIRECT" in rows
            print("PASS reproduced UDP disabled -> DIRECT")
            return
        assert any("[UDP]" in row and ":443 match IPCIDR(::/0) using REJECT" in row
                   for row in rows.splitlines())
        print("PASS IPv6 UDP 443 REJECT")
        for rule, target in [("DomainSuffix/claude.ai", "claude.ai"),
                             ("IPCIDR/160.79.104.0/23", "160.79.104.10"),
                             ("AND/((IPCIDR,117.131.35.214/32)", "117.131.35.214")]:
            assert any("[UDP] dial PROXY (match " + rule in line
                       and "--> " + target + ":443 error:" in line
                       for line in rows.splitlines()), target
            print("PASS UDP", target, "-> PROXY")
        for target in ["117.131.35.214:8443", "other.example.org:443"]:
            assert target + " match Match using REJECT" in rows, target
            print("PASS unrelated", target, "-> default")


if __name__ == "__main__":
    run(False)
    run(True)
    if "--live" in sys.argv[2:]:
        run(True, live=True)
