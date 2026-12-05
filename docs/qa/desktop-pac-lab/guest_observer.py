"""Guest-only connection observer. Python 3.9+, no elevated observer."""
import argparse
import asyncio
import ctypes
import json
import os
from pathlib import Path
import plistlib
import signal
import subprocess
import uuid
from pac_lab import DOMAINS, Lab

APP = Path("/Applications/Claude.app")


def executable(pid):
    buf = ctypes.create_string_buffer(4096)
    lib = ctypes.CDLL("/usr/lib/libproc.dylib")
    if lib.proc_pidpath(pid, buf, len(buf)) <= 0:
        return None
    return os.fsdecode(buf.value)


def role(path, app=APP):
    if not path:
        return "unknown"
    try:
        binary = Path(path).resolve(strict=True)
        app = app.resolve(strict=True)
        with (app / "Contents/Info.plist").open("rb") as f:
            name = plistlib.load(f)["CFBundleExecutable"]
        if binary == app / "Contents/MacOS" / name:
            return "desktop-main"
        frameworks = app / "Contents/Frameworks"
        if frameworks in binary.parents and binary.parent.name == "MacOS" and binary.parent.parent.parent.name.endswith(".app"):
            return "desktop-bundled-helper"
    except (OSError, KeyError, ValueError):
        return "unknown"
    return "other"


def owners(endpoint):
    proc = subprocess.run(["/usr/sbin/lsof", "-nP", "-a", "-iTCP@127.0.0.1:" + endpoint.split(":")[-1],
                           "-sTCP:ESTABLISHED", "-Fpn"], capture_output=True, timeout=2)
    pid, result = None, set()
    for line in proc.stdout.decode("ascii", "replace").splitlines():
        if line.startswith("p") and line[1:].isdigit():
            pid = int(line[1:])
        elif line == "n" + endpoint and pid:
            result.add(pid)
    return result if proc.returncode == 0 else set()


def identify(client, server):
    endpoint = f"127.0.0.1:{client}->127.0.0.1:{server}"
    try:
        matches = owners(endpoint)
        if len(matches) == 1:
            pid, = matches
            path = executable(pid)
            if path and matches == owners(endpoint) and path == executable(pid):
                return dict(pid=pid, executable=path, role=role(path), identity="socket-path-observed")
    except (OSError, subprocess.SubprocessError):
        pass
    return dict(pid=None, executable=None, role="unknown", identity="unobservable")


class Observer(Lab):
    def __init__(self, directory, fault, run):
        super().__init__(directory, 0)
        self.failed = fault
        self.run = run

    def log(self, **fields):
        super().log(run=self.run, **fields)

    async def denied(self, writer, host, port):
        # Never persist arbitrary authority text, credentials, or unknown host labels.
        safe = host in DOMAINS
        port_number = int(port) if port.isascii() and port.isdigit() and len(port) <= 5 else None
        cid = uuid.uuid4().hex
        src = writer.get_extra_info("peername")[1]
        dst = writer.get_extra_info("sockname")[1]
        self.log(event="connect_start", cid=cid, host=host if safe else "[redacted]",
                 port=port_number if port_number and port_number <= 65535 else None,
                 client_port=src, proxy_port=dst, denied=True)
        self.log(event="identity", cid=cid, **await asyncio.to_thread(identify, src, dst))
        self.log(event="connect_end", cid=cid, established=False)

    async def tunnel(self, reader, writer, host):
        cid = uuid.uuid4().hex
        src = writer.get_extra_info("peername")[1]
        dst = writer.get_extra_info("sockname")[1]
        self.log(event="connect_start", cid=cid, host=host, port=443, client_port=src, proxy_port=dst)
        identity = await asyncio.to_thread(identify, src, dst)
        self.log(event="identity", cid=cid, **identity)
        try:
            remote, upstream = await asyncio.wait_for(asyncio.open_connection(host, 443), 5)
        except (OSError, asyncio.TimeoutError):
            self.log(event="connect_end", cid=cid, established=False)
            writer.write(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
            return
        pumps = []
        try:
            writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await writer.drain()
            self.log(event="established", cid=cid)
            async def pump(src, dst):
                while True:
                    block = await src.read(32768)
                    if not block:
                        dst.write_eof()
                        return
                    dst.write(block)
                    await dst.drain()
            pumps = [asyncio.create_task(pump(reader, upstream)), asyncio.create_task(pump(remote, writer))]
            await asyncio.wait_for(asyncio.gather(*pumps), 120)
        finally:
            for task in pumps:
                task.cancel()
            upstream.close()
            self.log(event="connect_end", cid=cid)


def summary(directory):
    rows = [json.loads(line) for line in (directory / "events.jsonl").read_text().splitlines()]
    conns = {}
    for row in rows:
        cid = row.get("cid")
        if row["event"] == "connect_start":
            conns[cid] = dict(cid=cid, host=row["host"], port=row["port"], utc=row["utc"], denied=row.get("denied",False),
                              pid=None, executable=None, role="unknown", established=None)
        elif cid in conns:
            if row["event"] == "identity":
                conns[cid].update({k: row[k] for k in ("pid", "executable", "role")})
            if row["event"] == "established":
                conns[cid]["established"] = True
            if row["event"] == "connect_end":
                conns[cid]["end_utc"] = row["utc"]
                if "established" in row:
                    conns[cid]["established"] = row["established"]
    roles = {c["role"] for c in conns.values() if not c["denied"]}
    return dict(run=rows[0]["run"], pac_status=[r["status"] for r in rows if r["event"] == "pac"],
                pac_listener_stopped=any(r["event"]=="pac_listener_stopped" for r in rows),
                proxy_hits=sum(not c["denied"] for c in conns.values()), denied_hits=sum(c["denied"] for c in conns.values()), desktop_main_observed="desktop-main" in roles,
                bundled_helper_observed="desktop-bundled-helper" in roles,
                connections=list(conns.values()), request_path="不可观测",
                fault_direct="不可观测，须独立同请求路径证据", complete=rows[-1]["event"]=="stopped")


async def serve(args):
    if os.geteuid() == 0:
        raise SystemExit("请以 guest 普通测试账户运行")
    os.umask(0o077)
    args.directory.mkdir(mode=0o700, exist_ok=False)
    run = uuid.uuid4().hex
    lab = Observer(args.directory, args.mode=="503", run)
    proxy = await asyncio.start_server(lambda r,w: lab.connection(r,w,False),"127.0.0.1",0,limit=8192)
    lab.proxy_port = proxy.sockets[0].getsockname()[1]
    pac = await asyncio.start_server(lambda r,w: lab.connection(r,w,True),"127.0.0.1",0,limit=8192)
    port = pac.sockets[0].getsockname()[1]
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    def stop_pac():
        pac.close()
        lab.log(event="pac_listener_stopped")
    loop.add_signal_handler(signal.SIGHUP,stop_pac)
    for sig in (signal.SIGINT,signal.SIGTERM):
        loop.add_signal_handler(sig,stop.set)
    url = f"http://127.0.0.1:{port}/proxy.pac?run={run}"
    lab.log(event="ready", mode=args.mode, pac=port, proxy=lab.proxy_port, url=url)
    print(url, flush=True)
    async with proxy,pac:
        await stop.wait()
    tasks=list(lab.tasks)
    for task in tasks:
        task.cancel()
    await asyncio.gather(*tasks,return_exceptions=True)
    lab.log(event="stopped")
    (args.directory/"summary.json").write_text(json.dumps(summary(args.directory),ensure_ascii=False,indent=2)+"\n")


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("directory",type=Path)
    p.add_argument("--mode",choices=["normal","503"],default="normal")
    p.add_argument("--summary",action="store_true")
    a=p.parse_args()
    if a.summary:
        print(json.dumps(summary(a.directory),ensure_ascii=False,indent=2))
    else:
        asyncio.run(serve(a))
