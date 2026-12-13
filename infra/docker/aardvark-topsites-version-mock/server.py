#!/usr/bin/env python3
"""Aardvark Topsites PHP footer mock. AT_MODE: vuln (release 4.1.0, under /topsites), patched (5.2.1)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

VERSION = "4.1.0" if os.environ.get("AT_MODE", "patched") == "vuln" else "5.2.1"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body=b""):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if urlsplit(self.path).path in ("/topsites/index.php",):
            return self._send(200, "<html><body>Top sites<br />Powered By Aardvark Topsites PHP %s</body></html>" % VERSION)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
