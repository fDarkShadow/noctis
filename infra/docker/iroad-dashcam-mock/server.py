#!/usr/bin/env python3
"""Dash cam web server with its recording folder, open (vuln) or behind authentication (patched)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("IROAD_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body=""):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        listing = ('<html><head><title>Index of /mnt/extsd/event/</title></head><body>'
                   '<a href="../">../</a><br><a href="20250101_120000_F.MP4">20250101_120000_F.MP4</a></body></html>')
        if MODE == "catchall":
            self._send(200, listing)
        elif MODE == "empty":
            self._send(200 if self.path == "/mnt/extsd/event/" else 404,
                       '<html><a href="../">../</a></html>')
        elif self.path != "/mnt/extsd/event/":
            self._send(404, "Not found")
        elif MODE == "vuln":
            self._send(200, listing)
        else:
            self._send(401, "Unauthorized")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
