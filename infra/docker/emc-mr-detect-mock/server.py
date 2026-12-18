#!/usr/bin/env python3
"""EMC M&R (Watch4net) About page mock (no CVE).

GET /APG/info/about, /centralized-management/info/about, /device-discovery/info/about

EMR_MODE
  vuln     /APG/info/about answers with the About page
  vuln_dd  only /device-discovery/info/about answers (later directory of the check)
  patched  the pages are not served (404)
  echo     every path returns the page (control must suppress it)
  partial  200 page without the EMC Corporation text (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("EMR_MODE", "patched")
PAGE = ("<html><head><title>About - EMC M&amp;R</title></head><body>EMC M&amp;R v6.5u3 - 12345<br>"
        "Copyright EMC Corporation. All rights reserved.</body></html>")
DIRS = ("/APG", "/centralized-management", "/device-discovery")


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
        if MODE == "vuln" and path == "/APG/info/about":
            return self._send(200, PAGE)
        if MODE == "vuln_dd" and path == "/device-discovery/info/about":
            return self._send(200, PAGE)
        if MODE == "partial" and path in [d + "/info/about" for d in DIRS]:
            return self._send(200, "<html><head><title>About - EMC M&amp;R</title></head></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
