#!/usr/bin/env python3
"""frevvo mock (CVE-2026-19677): the login page footer.

FREVVO_MODE: vuln (11.0.14), patched (11.0.17), other (another product's page).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("FREVVO_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path != "/frevvo/web/login" or MODE == "other":
            return self._send(404 if self.path != "/frevvo/web/login" else 200, "<html>Sign in 11.0.14</html>")
        v = "11.0.14.6767d58" if MODE == "vuln" else "11.0.17.0000000"
        self._send(200, '<title>frevvo :: Login</title><span id="footer-product"><span title="">frevvo <small>v%s</small></span>, </span>' % v)

    def do_HEAD(self):
        self._send(404, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
