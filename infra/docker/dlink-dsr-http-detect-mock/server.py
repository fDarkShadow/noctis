#!/usr/bin/env python3
"""D-Link DSR web interface mock (no CVE).

DSRD_MODE
  vuln         GET / is a meta refresh to /scgi-bin/platform.cgi, which serves the login page
  vuln_direct  GET / serves the login page itself
  patched      nothing is served (404)
  echo         every path returns the login page (control must suppress it)
  partial      200 page without the DSR markers (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("DSRD_MODE", "patched")
PAGE = '<html><head><title>D-Link : Unified Services Router </title></head><body><div>Product Page : DSR-250N</div><div>Firmware Version: 3.14B12</div></body></html>'
REFRESH = '<html><head><meta http-equiv="refresh" content="0; URL=/scgi-bin/platform.cgi"></head></html>'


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
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, PAGE)
        if MODE == "partial":
            return self._send(200, "<html><head><title>Welcome</title></head></html>") if path in ("/", "/scgi-bin/platform.cgi") else self._send(404, "Not found")
        if MODE == "vuln" and path == "/":
            return self._send(200, REFRESH)
        if MODE == "vuln" and path == "/scgi-bin/platform.cgi":
            return self._send(200, PAGE)
        if MODE == "vuln_direct" and path == "/":
            return self._send(200, PAGE)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
