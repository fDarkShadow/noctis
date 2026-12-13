#!/usr/bin/env python3
"""Seagate Personal Cloud Media Server mock. SPC_MODE: vuln (dirId UNION SELECT arithmetic is evaluated into the JSON
listing) | patched (dirId ignored) | echo (every request prints a listing that repeats the raw query -> the request holds
only the factors, so it never contains the product)."""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, unquote_plus
from mocklib import serve

MODE = os.environ.get("SPC_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path != "/folderViewAllFiles.psp":
            return self._send(404, "Not found")
        q = unquote_plus(u.query)
        name = "photo.jpg"
        if MODE == "echo":
            name = q
        elif MODE == "vuln":
            m = re.search(r"union select null,(\d+)\*(\d+),null,", q)
            if m:
                name = str(int(m.group(1)) * int(m.group(2)))
        body = json.dumps({"parentdirId": "1", "files": [{"name": name, "thumbUrl": "/thumb/1.jpg"}]})
        self._send(200, body)

    def do_POST(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
