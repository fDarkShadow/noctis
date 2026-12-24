#!/usr/bin/env python3
"""APC Network Management Card 4 traversal mock (CVE-2024-58310).

APCNMC4_MODE
  vuln      /logon.htm is the APC logon page and the encoded traversal reads /etc/passwd
  patched   same logon page, traversal refused (404)
  catchall  every traversal request returns passwd (the absent-file control must catch it)
  other     another product that leaks passwd on the traversal, without the APC logon page
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote
from mocklib import serve

MODE = os.environ.get("APCNMC4_MODE", "patched")
LOGON = "<html><head><title>APC | Log On</title></head><body><form action='/Forms/login1'></form></body></html>"
PASSWD = "root:x:0:0:root:/home/root:/bin/sh\ndaemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        raw = self.path.lower()
        traversal = raw.startswith("/%2e%2e%2f")
        target = unquote(self.path)
        if traversal and MODE == "catchall":
            return self._send(200, PASSWD)
        if traversal and MODE in ("vuln", "other") and target.endswith("../etc/passwd"):
            return self._send(200, PASSWD)
        if self.path == "/logon.htm":
            return self._send(200, "<html><body>Welcome</body></html>" if MODE == "other" else LOGON)
        self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
