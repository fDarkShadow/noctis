#!/usr/bin/env python3
"""Surya screenshot server (surya_screenshot 0.22.1). Modes: vuln, patched, other, catchall."""
import base64
import json
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("SURYA_MODE", "patched")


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
            title = "Another viewer" if MODE == "other" else "Surya \u00b7 Full-Page OCR"
            self._send(200, "<html><head><title>%s</title></head><body></body></html>" % title, "text/html; charset=utf-8")
        else:
            self._send(404, "Not Found", "text/plain")

    def do_POST(self):
        path = str(self._json().get("file_path", ""))
        if self.path != "/info":
            self._send(404, "Not Found", "text/plain")
        elif MODE == "catchall":
            self._send(200, '{"page_count":1}')
        elif MODE == "patched":
            self._send(403, '{"error":"path not allowed"}')
        elif path == "/etc/passwd":
            self._send(200, '{"page_count":1}')
        else:
            self._send(400, json.dumps({"error": "File not found: " + path}))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
