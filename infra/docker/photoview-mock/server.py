#!/usr/bin/env python3
"""Photoview mock: GraphQL siteInfo and the album download route (CVE-2026-96673).

vuln    a non-numeric album id is used as an SQL condition: 403 when valid, 404 when it names an unknown column
patched a non-numeric album id answers 400
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

VULN = os.environ.get("PHOTOVIEW_MODE", "patched") == "vuln"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        m = re.fullmatch(r"/api/download/album/([^/]+)/[^/]+", self.path.split("?", 1)[0])
        if not m:
            return self._send(404, "404 page not found\n")
        album = unquote(m.group(1))
        if album.isdigit():
            return self._send(403, "unauthorized")
        if not VULN:
            return self._send(400, "invalid album id\n")
        if re.fullmatch(r"\d+=\d+", album):
            return self._send(403, "unauthorized")
        return self._send(404, "404")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        query = self.rfile.read(length).decode("utf-8", "replace")
        if self.path == "/api/graphql" and "siteInfo" in query:
            return self._send(200, '{"data":{"siteInfo":{"initialSetup":false}}}', "application/json")
        return self._send(404, "404 page not found\n")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
