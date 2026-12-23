#!/usr/bin/env python3
"""CWP user panel mock (CVE-2026-57517): POST /<user>/ with userRes. vuln runs the
SLEEP() of the injected UNION SELECT, patched ignores it, slow delays every
reply alike (no injection)."""
import os
import re
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("CWP_MODE", "patched")

USERS = {"noctisuser"}
PAYLOAD = re.compile(r'^" AND 1=0 UNION SELECT [0-9,]+ FROM DUAL WHERE SLEEP\((\d+)\)#$')

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Server", "cwpsrv")
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._send(200, "<html><head><title>CWP | User</title></head><body>Control WebPanel</body></html>")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        user = self.path.strip("/")
        if user not in USERS:
            return self._send(404, "Not found")
        m = PAYLOAD.match(urllib.parse.parse_qs(body).get("userRes", [""])[0])
        if MODE == "vuln" and m:
            time.sleep(min(int(m.group(1)), 10))
        elif MODE == "slow":
            time.sleep(2)
        self._send(200, "<html><body>Login</body></html>")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
