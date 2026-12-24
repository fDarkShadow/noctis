#!/usr/bin/env python3
"""SysAid On-Prem lshw agent endpoint mock (CVE-2025-2777).

vuln     POST /lshw resolves the external parameter entity of the XML body.
patched  external entities disabled: 200 OK, nothing fetched.
SYSAID_LSHW_PATH  endpoint path (default /lshw, /sysaid/lshw for a context install).
"""
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("SYSAID_LSHW_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")

    def do_GET(self):
        self._send(200, "<html><head><title>SysAid Help Desk Software</title></head></html>")

    def do_POST(self):
        body = self._body()
        if self.path.split("?")[0] != os.environ.get("SYSAID_LSHW_PATH", "/lshw"):
            return self._send(404, "Not found")
        m = re.search(r'<!ENTITY % \w+ SYSTEM "(http://[^"]+)">\s*%\w+;', body)
        if MODE == "vuln" and m:
            try:
                urllib.request.urlopen(m.group(1), timeout=5).read()
            except OSError:
                pass
        self._send(200, "OK", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
