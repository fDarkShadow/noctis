#!/usr/bin/env python3
"""OctoPi (OctoPrint on Raspberry Pi) web interface detected mock (no CVE).

GET /

OCTO_MODE
  vuln     the page carries the markers
  patched  the page is not served (404)
  echo     every path returns the page (control must suppress it)
  auth     401 with WWW-Authenticate: Basic realm="OctoPi" (every path)
  badauth  401 with another realm (FP guard)
  partial  200 page without the markers (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("OCTO_MODE", "patched")
PAGE = "<html><head><title>OctoPrint</title></head><body><span class=\"plugin_octopi_support_version\">0.17.0</span></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=()):
        body = body.encode()
        self.send_response(code)
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, PAGE)
        if MODE == "auth":
            return self._send(401, "Unauthorized", (("WWW-Authenticate", 'Basic realm="OctoPi"'),))
        if MODE == "badauth":
            return self._send(401, "Unauthorized", (("WWW-Authenticate", 'Basic realm="Router"'),))
        if path == "/":
            if MODE == "vuln":
                return self._send(200, PAGE)
            if MODE == "partial":
                return self._send(200, "<html><head><title>Welcome</title></head></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
