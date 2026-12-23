#!/usr/bin/env python3
"""TEN Framework TMAN Designer 0.11.71. Modes: vuln, patched, other, catchall."""
import base64
import json
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("TEN_MODE", "patched")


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

    def _json(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        try:
            return json.loads(raw or b"{}")
        except ValueError:
            return {}

    def do_GET(self):
        if self.path == "/":
            title = "Other Manager" if MODE == "other" else "TEN Manager"
            self._send(200, "<!doctype html><html><head><title>%s</title></head></html>" % title, "text/html")
        elif self.path == "/api/designer/v1/version":
            self._send(200, '{"status":"ok","data":{"version":"0.11.71"}}')
        else:
            self._send(404, "")

    def do_POST(self):
        path = str(self._json().get("file_path", ""))
        ok = json.dumps({"status": "ok", "data": {"content": "root:x:0:0:root:/root:/bin/bash\n"}}, separators=(",", ":"))
        if self.path != "/api/designer/v1/file-content":
            self._send(404, "")
        elif MODE == "catchall":
            self._send(200, ok)
        elif MODE == "patched":
            self._send(401, '{"status":"fail","data":null}')
        elif path == "/etc/passwd":
            self._send(200, ok)
        else:
            self._send(400, '{"status":"fail","data":null}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
