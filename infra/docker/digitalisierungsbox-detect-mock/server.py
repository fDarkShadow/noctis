#!/usr/bin/env python3
"""Digitalisierungsbox web interface detection mock (no CVE).

GET /cgi-bin/status.xml
GET /

DBOX_MODE
  vuln     every path answers with its markers
  only0    only path 0 answers
  only1    only path 1 answers
  patched  nothing is served (404)
  echo     every path returns the first page (control must suppress it)
  partial  200 pages without the markers (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("DBOX_MODE", "patched")
PAGES = {
    "/cgi-bin/status.xml": "<?xml version=\"1.0\"?><status><sysName>Digitalisierungsbox STANDARD</sysName><firmware>10.1.28</firmware></status>",
    "/": "<html><head><script>Env.setAppName('x')</script></head><body><div title=\"Digitalisierungsbox STANDARD\"></div></body></html>",
}
ORDER = list(PAGES)
PLAIN = "<html><head><title>Welcome</title></head></html>"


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
            return self._send(200, PAGES[ORDER[0]])
        if path in PAGES:
            if MODE == "vuln":
                return self._send(200, PAGES[path])
            if MODE.startswith("only") and ORDER.index(path) == int(MODE[4:]):
                return self._send(200, PAGES[path])
            if MODE == "partial":
                return self._send(200, PLAIN)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
