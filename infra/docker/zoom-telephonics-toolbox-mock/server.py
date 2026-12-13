#!/usr/bin/env python3
"""Zoom Telephonics ADSL router toolbox mock (no CVE).

ZOOM_MODE
  vuln      / answers 401 (Nucleus server), /hag/pages/toolbox.htm returns the Advanced Setup page without login
  patched   the toolbox page asks for authentication too (401)
  catchall  every path returns 200 with the Advanced Setup page (the start page is not 401, so the gate stays closed)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("ZOOM_MODE", "patched")
PAGE = "<html><head><title>Advanced Setup</title></head><body>WAN Configuration<br>ADSL Status</body></html>"


class Handler(BaseHTTPRequestHandler):
    server_version = "Nucleus/4.3"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.partition("?")[0]
        auth = [("WWW-Authenticate", 'Basic realm="Zoom"')]
        if MODE == "catchall":
            self._send(200, PAGE)
        elif path == "/hag/pages/toolbox.htm" and MODE == "vuln":
            self._send(200, PAGE)
        elif path == "/" or path == "/hag/pages/toolbox.htm":
            self._send(401, "Unauthorized", auth)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
