#!/usr/bin/env python3
"""Sweet Date mock for CVE-2024-43222. SD_MODE: vuln | patched | other (product absent)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("SD_MODE", "patched")
VERSION = "3.7.3" if MODE == "vuln" else "3.8.0"
FILE = "/wp-content/themes/sweetdate/style.css"
BODY = '/*\nTheme Name: Sweet Date - More than a Wordpress Dating Theme\nVersion: {v}\n*/\n'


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
        path = self.path.split("?")[0]
        if MODE != "other" and path == FILE:
            self._send(200, BODY.format(v=VERSION), "text/css")
        elif path == "/":
            self._send(200, "<html><body>Home</body></html>")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
