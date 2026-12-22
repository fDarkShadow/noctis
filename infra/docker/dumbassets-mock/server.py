#!/usr/bin/env python3
"""DumbAssets mock for CVE-2026-45230 (path traversal in POST /api/delete-file).

DUMBASSETS_MODE=vuln   resolves the path without containment, as 1.0.11 does (nothing is really removed)
DUMBASSETS_MODE=patched rejects paths that leave the data directory
DUMBASSETS_MODE=pin    PIN protection on: the API answers 401
"""
import json
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("DUMBASSETS_MODE", "patched")
CONFIG_JS = """
        window.appConfig = {
            basePath: '',
            siteTitle: 'DumbAssets',
            version: '1.0.11',
            defaultSettings: {"notificationSettings":{"notifyAdd":true}},
        };
"""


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
        if self.path == "/config.js":
            self._send(200, CONFIG_JS, "application/javascript")
        else:
            self._send(404, '{"error":"Not found"}')

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path != "/api/delete-file":
            return self._send(404, '{"error":"Not found"}')
        if MODE == "pin":
            return self._send(401, '{"error":"Please enter your PIN"}')
        try:
            path = str(json.loads(data)["path"])
        except (ValueError, KeyError, TypeError):
            return self._send(400, '{"error":"No file path provided"}')
        target = posixpath.normpath(posixpath.join("/app", path.lstrip("/")))
        if MODE != "vuln" and not target.startswith("/app/data/"):
            return self._send(400, '{"error":"Invalid file path"}')
        if target in ("/", "/etc", "/app", "/proc", "/tmp"):
            return self._send(500, '{"error":"Failed to delete file"}')
        self._send(200, '{"message":"File already deleted"}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
