#!/usr/bin/env python3
"""MILLENSYS Vision Tools Workspace settings pages (CVE-2025-63958).

MILLENSYS_MODE: vuln, patched (login required), catchall (every path returns the same settings text),
other (an unrelated control panel on the same path).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("MILLENSYS_MODE", "patched")

PANEL = "<html><title>Vision Tools Workspace</title><h1>WorkSpace Control Panel</h1>" \
        "<a href='/MILLENSYS/edit/Settings.MillenSys'>Web Settings</a></html>"
SETTINGS = "<html><h2>MiGlobal Database</h2><input name='Server' value='db01'><input name='Password' value='x'>" \
           "<h2>MiReport Database</h2></html>"
LOGIN = "<html><title>Vision Tools Workspace</title><form><input type='password' name='p'></form></html>"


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
        if MODE == "catchall":
            self._send(200, PANEL + SETTINGS)
        elif MODE == "other" and self.path.startswith("/MILLENSYS/"):
            self._send(200, "<html><h1>Workspace Control Panel</h1></html>")
        elif self.path == "/MILLENSYS/settings":
            self._send(200, PANEL if MODE == "vuln" else LOGIN)
        elif self.path == "/MILLENSYS/edit/Settings.MillenSys":
            self._send(200, SETTINGS if MODE == "vuln" else LOGIN)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
