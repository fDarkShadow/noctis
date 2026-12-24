#!/usr/bin/env python3
"""Allsky WebUI includes/save_file.php (CVE-2024-44373). Nothing is ever written.

ALLSKY_SAVE_MODE: vuln (login disabled) / old (first releases, shorter error message) / patched (login required) / other (a page that reflects the request).
"""
import os
from urllib.parse import parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("ALLSKY_SAVE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        path = parse_qs(raw).get("path", [""])[0]
        if MODE == "other":
            return self._send(200, "Request to save %s does not exist (path=%s)!" % (path, path))
        if self.path != "/includes/save_file.php":
            return self._send(404, "Not found")
        if MODE == "patched":
            return self._send(401, "Not authorized", headers=[("WWW-Authenticate", 'Basic realm="Allsky Camera"')])
        if MODE == "old":
            return self._send(200, "E\tFile to save '%s' does not exist!" % path)
        file = path.replace("config/", "/home/pi/allsky/config/") if path.startswith("config") else path
        self._send(200, "E\tFile to save '%s' does not exist (path=%s)!" % (file, path))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
