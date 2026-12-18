#!/usr/bin/env python3
"""NetApp Data ONTAP web interface detected mock (no CVE).

NETAPP_MODE
  vuln     Server: NetApp//9.8P1 on every reply (header branch, version read)
  vuln2    Server: Data ONTAP/8.2.3 (second banner form)
  sysmgr   no banner; /sysmgr/SysMgr.html serves the System Manager page (page branch)
  patched  plain server, nothing NetApp (404 everywhere)
  echo     no banner; every path serves the System Manager page (honeypot; the control must suppress it)
  partial  no banner; /sysmgr/SysMgr.html has the meta tag but not the script reference (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("NETAPP_MODE", "patched")
SERVER = {"vuln": "NetApp//9.8P1", "vuln2": "Data ONTAP/8.2.3"}.get(MODE, "Apache")
PAGE = ('<html><head><meta sm_build_version="9.8"><script src="sysmgr/sysmgr.nocache.js"></script></head>'
        "<body>OnCommand System Manager</body></html>")
PARTIAL = '<html><head><meta sm_build_version="9.8"></head><body>Welcome</body></html>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Server", SERVER)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, PAGE)
        if path == "/sysmgr/SysMgr.html":
            if MODE == "sysmgr":
                return self._send(200, PAGE)
            if MODE == "partial":
                return self._send(200, PARTIAL)
        if MODE in ("vuln", "vuln2") and path == "/":
            return self._send(200, "<html>storage</html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
