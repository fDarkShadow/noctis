#!/usr/bin/env python3
"""Sante PACS Server web server.

SANTE_MODE: vuln (win.ini readable below /assets/) | patched | catchall (every path returns win.ini) | other (not the product).
"""
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("SANTE_MODE", "patched")
WININI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n"
HOME = ('<!DOCTYPE html><html><head><title>Sante PACS Server</title></head><body><form method="get" action="loginpage">'
        '<h1>To use this system you must login</h1></form>'
        '<a href="https://www.santesoft.com/index.html">Santesoft LTD</a></body></html>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/":
            return self._send(200, "<html><body>Another server</body></html>" if MODE == "other" else HOME)
        if MODE == "catchall":
            return self._send(200, WININI, "text/plain")
        escaped = self.path.startswith("/assets/") and posixpath.normpath(self.path).lower() == "/windows/win.ini"
        if escaped and MODE in ("vuln", "other"):
            return self._send(200, WININI, "application/octet-stream")
        self._send(404, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
