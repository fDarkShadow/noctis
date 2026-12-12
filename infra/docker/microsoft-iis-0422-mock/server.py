#!/usr/bin/env python3
"""PROPFIND internal IP disclosure mock (CVE-2002-0422).

IIS0422_MODE:
  vuln     PROPFIND replies carry Content-Location: http://10.1.2.3/...
  patched  PROPFIND replies use the Host name
  echo     honeypot: every reply (GET too) mentions the private address
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("IIS0422_MODE", "patched")
INTERNAL = "10.1.2.3"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        body = "<html><body>Welcome%s</body></html>" % (" (%s)" % INTERNAL if MODE == "echo" else "")
        self._send(200, body)

    def do_PROPFIND(self):
        host = INTERNAL if MODE in ("vuln", "echo") else self.headers.get("Host", "localhost")
        self._send(207, "<?xml version=\"1.0\"?><D:multistatus xmlns:D=\"DAV:\"/>",
                   [("Content-Location", "http://%s/" % host)])


if __name__ == "__main__":
    serve(Handler, HTTPServer)
