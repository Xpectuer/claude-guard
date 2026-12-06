#!/usr/bin/env python3
"""A QA PAC server and two HTTP responders. Serve only synthetic GETs."""
import argparse
import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import re
from urllib.parse import urlsplit

class Control(BaseHTTPRequestHandler):
    def do_GET(self):
        uri = urlsplit(self.path)
        role = self.server.role
        if re.fullmatch(r"/probe/[a-zA-Z0-9-]{1,80}", uri.path):
            kind = "text/plain"
            data = (role + " " + uri.path).encode()
        else:
            self.send_error(404)
            return
        print(json.dumps({"at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                          "role": role, "peer": self.client_address, "path": self.path}), flush=True)
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("role", choices=["origin"])
    parser.add_argument("--origin-ip", required=True)
    a = parser.parse_args()
    server = ThreadingHTTPServer((a.origin_ip, 19878), Control)
    server.role = a.role
    server.serve_forever()
