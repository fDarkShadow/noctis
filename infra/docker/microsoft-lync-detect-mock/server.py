#!/usr/bin/env python3
"""Microsoft Lync Server detection mock (no CVE).

GET /

MSLYNCD_MODE
  vuln     any path answers 403 with "Server: RTC/6.0"
  patched  404 with a generic Server header
  partial  200 generic page, "RTC/6.0" only in the body (FP guard)
  old      "Server: RTC/4.0" (version outside the matched range)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("MSLYNCD_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    server_version = {"vuln": "RTC/6.0", "old": "RTC/4.0"}.get(MODE, "httpd")
    sys_version = ""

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
        if MODE == "vuln":
            return self._send(403, "Forbidden")
        if MODE == "partial":
            return self._send(200, "<html><body>RTC/6.0 mention</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
