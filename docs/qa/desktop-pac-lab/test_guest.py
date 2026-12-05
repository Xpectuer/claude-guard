"""All sockets in these controls are loopback. Never change system preferences."""
import asyncio
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import unittest
import urllib.request
from unittest.mock import patch
from guest_observer import Observer, identify, executable, summary


class Controls(unittest.IsolatedAsyncioTestCase):
    async def test_forward(self):
        with tempfile.TemporaryDirectory() as d:
            lab=Observer(Path(d),False,"selftest")
            lab.log(event="ready")
            async def sink(r,w):
                await r.read()
                w.close()
            backend=await asyncio.start_server(sink,"127.0.0.1",0)
            proxy=await asyncio.start_server(lambda r,w:lab.connection(r,w,False),"127.0.0.1",0)
            real=asyncio.open_connection
            async def local(host,port):
                self.assertEqual((host,port),("claude.ai",443))
                return await real("127.0.0.1",backend.sockets[0].getsockname()[1])
            async with backend,proxy:
                async def request():
                    r,w=await real("127.0.0.1",proxy.sockets[0].getsockname()[1])
                    w.write(b"CONNECT claude.ai:443 HTTP/1.1\r\nProxy-Authorization: SECRET-CONTROL\r\n\r\n")
                    await w.drain()
                    head=await r.readuntil(b"\r\n\r\n")
                    if b"200 " in head:
                        w.write(b"BODY-CONTROL")
                        w.write_eof()
                    await r.read()
                    w.close()
                    return head
                with patch("guest_observer.asyncio.open_connection",local):
                    self.assertIn(b"200 ",await request())
                with patch("guest_observer.asyncio.open_connection",side_effect=OSError()):
                    self.assertIn(b"502 ",await request())
            result=summary(Path(d))
            self.assertEqual([s["established"] for s in result["connections"]],[True,False])
            for s in result["connections"]:
                self.assertEqual(s["pid"],os.getpid())
                self.assertEqual(s["executable"],executable(os.getpid()))
                self.assertNotIn(s["role"],("desktop-main","desktop-bundled-helper"))
            raw=(Path(d)/"events.jsonl").read_text()
            for sensitive in ("BODY-CONTROL","SECRET-CONTROL","Authorization"):
                self.assertNotIn(sensitive,raw)
            self.assertIsNone(identify(1,2)["pid"])

    def test_cold(self):
        with tempfile.TemporaryDirectory() as d:
            dest=Path(d)/"run"
            p=subprocess.Popen([sys.executable,"guest_observer.py",str(dest),"--mode","503"],stdout=subprocess.PIPE,text=True)
            try:
                url=p.stdout.readline().strip()
                opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
                with self.assertRaises(urllib.error.HTTPError) as e:
                    opener.open(url,timeout=2)
                self.assertEqual(e.exception.code,503)
                p.send_signal(signal.SIGHUP)
                import time
                for _ in range(100):
                    if summary(dest)["pac_listener_stopped"]: break
                    time.sleep(.02)
                with self.assertRaises(urllib.error.URLError):
                    opener.open(url,timeout=2)
                ready=json.loads((dest/"events.jsonl").read_text().splitlines()[0])
                with socket.create_connection(("127.0.0.1",ready["proxy"]),timeout=1): pass
            finally:
                p.terminate()
                p.wait(timeout=4)
                p.stdout.close()
            self.assertTrue(summary(dest)["complete"])
            self.assertEqual(summary(dest)["proxy_hits"],0)
            self.assertIn("不可观测",summary(dest)["fault_direct"])

if __name__=="__main__":
    unittest.main()
