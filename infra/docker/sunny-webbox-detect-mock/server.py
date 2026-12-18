#!/usr/bin/env python3
"""SMA Sunny WebBox detection mock (no CVE).

GET /

SWB_DETECT_MODE
  vuln     answers with Server: WebBox
  patched  the page is not served (404)
  other    200 with another Server header (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("SWB_DETECT_MODE", "patched")
PAGE = "<html><body>Sunny WebBox</body></html>"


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

    def version_string(self):
        return "WebBox" if MODE == "vuln" else "Apache"

    def do_GET(self):
        if MODE == "patched":
            return self._send(404, "Not found")
        self._send(200, PAGE)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
