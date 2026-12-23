#!/usr/bin/env python3
"""Home Assistant /hacsfiles mock (CVE-2021-47942).

HACS_MODE:
  vuln      ".." segments under /hacsfiles/ are followed: etc/passwd is served
  patched   such paths answer 404
  catchall  honeypot: every /hacsfiles/ path returns a passwd file
  other     passwd is served but the site is not Home Assistant
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("HACS_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/ash\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/manifest.json":
            name = "Files" if MODE == "other" else "Home Assistant"
            self._send(200, '{"background_color": "#FFFFFF", "name": "%s"}' % name, "application/manifest+json")
            return
        if self.path.startswith("/hacsfiles/"):
            if MODE == "catchall" or (MODE in ("vuln", "other") and self.path.endswith("/../etc/passwd")):
                self._send(200, PASSWD, "application/octet-stream")
                return
        self._send(404, "404: Not Found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
