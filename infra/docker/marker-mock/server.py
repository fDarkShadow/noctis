#!/usr/bin/env python3
import os
import json
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("MARKER_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    # vuln: marker 2.0.0 server.py, patched: the file name is reduced to its base name
    def do_GET(self):
        if self.path == "/":
            return self._send(200, "\n<h1>Marker API</h1>\n<ul>\n</ul>\n", "text/html; charset=utf-8")
        self._send(404, '{"detail":"Not Found"}')

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        found = re.search(rb'filename="([^"]*)"', body)
        if self.path != "/marker/upload" or not found:
            return self._send(404, '{"detail":"Not Found"}')
        name = found.group(1).decode("latin-1")
        if MODE == "vuln" and "/" in name:
            # open() on a folder that does not exist
            return self._send(500, "Internal Server Error", "text/plain; charset=utf-8")
        self._send(200, '{"success":false,"error":"Failed to load document (PDFium: Data format error)."}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
