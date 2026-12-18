#!/usr/bin/env python3
"""FXC router web interface detection mock (no CVE).

GET /

FXCD_MODE
  vuln     every path answers with its markers
  edge     "Access Edge Series" login page (second branch)
  patched  nothing is served (404)
  echo     every path returns the first page (control must suppress it)
  partial  200 pages without the markers (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("FXCD_MODE", "patched")
PAGES = {
    "/": "<html><body><table class=\"fxc_login_table\"><form action=\"/cgi-bin/login.apply\"></form></table></body></html>",
}
ORDER = list(PAGES)
EDGE = "<html><head><title>Access Edge Series</title><link rel=\"icon\" href=\"fig/fxc.ico\"></head><body>login</body></html>"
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
            if MODE == "edge":
                return self._send(200, EDGE)
            if MODE == "partial":
                return self._send(200, PLAIN)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
