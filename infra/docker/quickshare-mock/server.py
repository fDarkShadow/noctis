#!/usr/bin/env python3
# Mock for CVE-2010-3488 — QuickShare <= 1.0 "/.../" directory traversal.
#
# QUICKSHARE_MODE
#   vuln    : /.../ x N + ../ x N + <file> returns the file (no Server header, like QuickShare);
#             a traversal under a missing directory answers 404.
#   patched : every traversal answers 404.
#   blanket : every request returns the passwd file — the control must suppress it.
#   server  : vuln, but replies carry a Server header — the feed must not report it.
# QUICKSHARE_OS: linux (etc/passwd, default) | windows (windows/win.ini) | bootini (boot.ini)
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("QUICKSHARE_MODE", "patched")
OS = os.environ.get("QUICKSHARE_OS", "linux")
FILES = {
    "linux": {"etc/passwd": "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"},
    "windows": {"windows/win.ini": "; for 16-bit app support\n[fonts]\n[extensions]\n"},
    "bootini": {"boot.ini": "[boot loader]\ntimeout=30\n"},
}[OS]
PASSWD = FILES.get("etc/passwd", "root:x:0:0:root:/root:/bin/bash\n")
TRAVERSAL = re.compile(r"^/(?:\.\.\./)+(?:\.\./)+(.*)$")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send_response(self, code, message=None):
        # QuickShare sends no Server header
        self.send_response_only(code, message)
        self.send_header("Date", self.date_time_string())
        if MODE == "server":
            self.send_header("Server", "Apache/2.2.22")

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "blanket":
            return self._send(200, PASSWD)
        m = TRAVERSAL.match(self.path)
        if MODE in ("vuln", "server") and m and m.group(1) in FILES:
            return self._send(200, FILES[m.group(1)])
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
