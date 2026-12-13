#!/usr/bin/env python3
# Mock for CVE-2009-3733 — VMware Server / ESX /sdk directory traversal.
#
# VMWARE_MODE
#   vuln    : VMware Server page on /; /sdk/ + ../ x N + <file> returns the file
#             (literal or percent-encoded dots); a traversal to a missing file answers 404.
#   esx     : like vuln, but the root page is the ESX one and only percent-encoded dots work.
#   patched : same root page, every /sdk/ traversal answers 404.
#   blanket : root page + every request returns the passwd file — the control must suppress it.
#   nofp    : traversal works but the root page is not VMware — the feed must not report it.
# VMWARE_OS: linux (etc/passwd, default) | windows (windows/win.ini)
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("VMWARE_MODE", "patched")
OS = os.environ.get("VMWARE_OS", "linux")
FILES = {
    "linux": {"etc/passwd": "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"},
    "windows": {"windows/win.ini": "; for 16-bit app support\n[fonts]\n[extensions]\n"},
}[OS]
PASSWD = "root:x:0:0:root:/root:/bin/bash\n"
ROOT_ESX = "<html><head><title>VMware ESX Server 3.5</title></head><body>Welcome to VMware ESX</body></html>"
ROOT_SERVER = "<html><head><title>VMware Server 2.0.1</title></head><body>VMware Infrastructure Web Access</body></html>"
ROOT_OTHER = "<html><head><title>Generic web server</title></head><body>It works</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "blanket":
            return self._send(200, PASSWD if self.path != "/" else ROOT_SERVER)
        if self.path == "/":
            return self._send(200, {"esx": ROOT_ESX, "nofp": ROOT_OTHER}.get(MODE, ROOT_SERVER))
        if MODE in ("vuln", "esx", "nofp") and self.path.startswith("/sdk/"):
            rest = self.path[5:]
            if MODE == "esx" and "../" in rest:
                return self._send(404, "Not found")
            rest = unquote(rest)
            while rest.startswith("../"):
                rest = rest[3:]
            if rest in FILES:
                return self._send(200, FILES[rest])
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
