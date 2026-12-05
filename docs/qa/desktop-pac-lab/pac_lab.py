"""User-mode, loopback-only PAC and CONNECT observer. Python 3.9+."""
import argparse
import asyncio
from contextlib import suppress
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import signal
import uuid

DOMAINS = ("claude.ai", "anthropic.com", "claude.com", "claudeusercontent.com")


def utc():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


class Lab:
    def __init__(self, directory, proxy_port):
        self.directory = directory
        self.proxy_port = proxy_port
        self.version = 1
        self.failed = False
        self.tasks = set()

    def log(self, **fields):
        with (self.directory / "events.jsonl").open("a", encoding="utf-8") as out:
            print(json.dumps({"utc": utc(), **fields}), file=out)

    def mode(self, failed):
        self.version += 1
        self.failed = failed
        self.log(event="mode", version=self.version, failed=failed)

    async def connection(self, reader, writer, pac):
        task = asyncio.current_task()
        self.tasks.add(task)
        try:
            header = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)
            method, target, protocol = header.split(b"\r\n", 1)[0].decode("ascii").split()
            if pac and method == "GET" and target.partition("?")[0] == "/proxy.pac":
                status = "503 Service Unavailable" if self.failed else "200 OK"
                body = b"" if self.failed else (
                    "function FindProxyForURL(url, host) {\n"
                    " host = host.toLowerCase().replace(/\\.$/, '');\n"
                    " var names = " + json.dumps(DOMAINS) + ";\n"
                    " for (var i=0;i<names.length;i++) { var d=names[i];"
                    " if(host===d || dnsDomainIs(host,'.'+d)) return 'PROXY 127.0.0.1:"
                    + str(self.proxy_port) + "'; }\n return 'DIRECT';\n}"
                ).encode()
                self.log(event="pac", version=self.version, status=int(status[:3]))
                headers = (f"HTTP/1.1 {status}\r\nContent-Length: {len(body)}\r\n"
                           f"X-PAC-Version: {self.version}\r\nCache-Control: max-age=3, must-revalidate\r\n"
                           "Content-Type: application/x-ns-proxy-autoconfig\r\nConnection: close\r\n\r\n")
                writer.write(headers.encode() + body)
            elif not pac and method == "CONNECT":
                host, _, port = target.lower().rpartition(":")
                if port == "443" and any(host == d or host.endswith("." + d) for d in DOMAINS) and all(
                    part.isascii() and part and all(c.isalnum() or c == "-" for c in part)
                    for part in host.split(".")
                ):
                    await self.tunnel(reader, writer, host)
                else:
                    await self.denied(writer, host, port)
                    writer.write(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
            else:
                writer.write(b"HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n")
            await writer.drain()
        except (ValueError, UnicodeError, OSError, asyncio.IncompleteReadError,
                asyncio.LimitOverrunError, asyncio.TimeoutError):
            pass
        finally:
            writer.close()
            self.tasks.discard(task)

    async def denied(self, writer, host, port):
        pass

    async def tunnel(self, reader, writer, host):
        cid = uuid.uuid4().hex
        fields = dict(cid=cid, host=host, port=443, peer_port=writer.get_extra_info("peername")[1])
        self.log(event="connect_start", **fields)
        upstream = None
        pumps = []
        outcome = "canceled"
        try:
            remote, upstream = await asyncio.wait_for(asyncio.open_connection(host, 443), 5)
            writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await writer.drain()

            async def pump(source, dest):
                while True:
                    data = await source.read(32768)
                    if not data:
                        dest.write_eof()
                        return
                    dest.write(data)
                    await dest.drain()

            pumps = [asyncio.create_task(pump(reader, upstream)), asyncio.create_task(pump(remote, writer))]
            await asyncio.wait_for(asyncio.gather(*pumps), 120)
            outcome = "closed"
        except (OSError, asyncio.TimeoutError) as exc:
            outcome = type(exc).__name__
            if upstream is None:
                writer.write(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
        finally:
            for task in pumps:
                task.cancel()
            if upstream:
                upstream.close()
            self.log(event="connect_end", result=outcome, **fields)


async def main(args):
    os.umask(0o077)
    args.directory.mkdir(mode=0o700, exist_ok=False)
    lab = Lab(args.directory, args.proxy_port)
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig, fn in [(signal.SIGINT, stop.set), (signal.SIGTERM, stop.set),
                    (signal.SIGUSR1, lambda: lab.mode(True)), (signal.SIGUSR2, lambda: lab.mode(False))]:
        loop.add_signal_handler(sig, fn)
    async with await asyncio.start_server(lambda r, w: lab.connection(r, w, False), "127.0.0.1", args.proxy_port, limit=8192):
        async with await asyncio.start_server(lambda r, w: lab.connection(r, w, True), "127.0.0.1", args.pac_port, limit=8192):
            lab.log(event="ready", pid=os.getpid(), pac=args.pac_port, proxy=args.proxy_port)
            print(f"READY http://127.0.0.1:{args.pac_port}/proxy.pac", flush=True)
            await stop.wait()
    tasks = list(lab.tasks)
    for task in tasks:
        task.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)
    lab.log(event="stopped")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--pac-port", type=int, default=18786)
    parser.add_argument("--proxy-port", type=int, default=18787)
    asyncio.run(main(parser.parse_args()))
