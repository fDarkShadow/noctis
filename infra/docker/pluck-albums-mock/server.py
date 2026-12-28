#!/usr/bin/env python3
"""Pluck albums image script: vuln (4.7.18), patched (4.7.19, file type filter), notfound (no Pluck)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("PLUCK_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body="", ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _route(self, method):
        form = ""
        if method == "POST":
            form = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        url = urlsplit(self.path)
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        query = parse_qs(url.query, keep_blank_values=True)
        HACK = "A hacking attempt has been detected. For security reasons, we're blocking any code execution."
        if MODE != "notfound" and path == "/data/modules/albums/albums_getimage.php":
            image = query.get("image", [""])[0]
            if ".." in image:
                return self._send(200, HACK)
            if MODE == "patched" and image[-4:].lower() not in ("jfif", ".png", ".jpg", ".gif", "jpeg"):
                return self._send(200, "An attempt to access a none image file is detected. For security reasons, we're blocking any code execution.")
            return self._send(404)
        return self._send(404, "Not found")

    def do_GET(self): self._route("GET")

    def do_POST(self): self._route("POST")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
