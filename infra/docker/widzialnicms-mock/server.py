#!/usr/bin/env python3
"""WidzialniCMS upload handlers /panel/upload.php and /panel/controllers/save_photo.php (no file is ever stored).

WIDZ_MODE  vuln (permission taken from uploadPermission) | patched
WIDZ_FIX   patched only: "session" (default, refuses any anonymous call) | "path" (still acknowledges a bare
           call but rejects the destination parameter)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("WIDZ_MODE", "patched") == "vuln"
FIX = os.environ.get("WIDZ_FIX", "session")
ENDPOINTS = {"/panel/upload.php": "uploadPath", "/panel/controllers/save_photo.php": "currentpath"}
ACK = '{"status":"ok","file":"container"}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parts = urlsplit(self.path)
        query = parse_qs(parts.query)
        if parts.path not in ENDPOINTS:
            self._send(404, "Not found", "text/plain")
        elif query.get("uploadPermission") != ["1"] or (not VULN and FIX == "session"):
            self._send(403, '{"status":"error","message":"no permission"}')
        elif not VULN and ENDPOINTS[parts.path] in query:
            self._send(400, "WIDFIX: bad path", "text/plain")
        else:
            self._send(200, ACK)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
