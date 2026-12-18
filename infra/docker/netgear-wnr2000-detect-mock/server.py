#!/usr/bin/env python3
"""NETGEAR WNR2000 router web interface mock (no CVE).

NETGEAR_WNR2000_DETECT_MODE
  vuln     every path -> 401 with WWW-Authenticate: Basic realm="NETGEAR wnr2000" (as the real router)
  patched  404, no authentication header
  partial  401 with another NETGEAR model's realm (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("NETGEAR_WNR2000_DETECT_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, realm=None):
        body = body.encode()
        self.send_response(code)
        if realm:
            self.send_header("WWW-Authenticate", 'Basic realm="%s"' % realm)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "vuln":
            return self._send(401, "Unauthorized", "NETGEAR wnr2000")
        if MODE == "partial":
            return self._send(401, "Unauthorized", "NETGEAR WNR1000")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
