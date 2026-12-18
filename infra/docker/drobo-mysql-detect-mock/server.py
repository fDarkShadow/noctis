#!/usr/bin/env python3
"""Drobo MySQL DroboApp web interface detection mock (no CVE).

GET /mysql/

DRMY_MODE
  vuln     the page carries the markers
  patched  the page is not served (404)
  echo     every path returns the page (control must suppress it)
  partial  200 page without the markers (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("DRMY_MODE", "patched")
PAGE = "<html><head><script src=\"/DroboAppsService.js\"></script></head><body><span class=\"appname\">DroboApp MySQL</span><span class=\"x\"></span> Start</body></html>"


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
        if path == "/mysql/":
            if MODE == "vuln":
                return self._send(200, PAGE)
            if MODE == "partial":
                return self._send(200, "<html><head><title>Welcome</title></head></html>")
        if path == "/mysql/api/drobo.php" and MODE == "vuln":
            return self._send(200, '{"mModel":"Drobo 5N2","mVersion":"4.1.1 [10.109.40574]","mESAID":"X"}')
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
