#!/usr/bin/env python3
"""Repomix web server mock (CVE-2026-59703). REPOMIX_MODE: vuln | patched.
Like the real server, /api/pack refuses non-browser user agents and always gzips its NDJSON."""
import gzip
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("REPOMIX_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, data, headers):
        self.send_response(code)
        for name, value in headers.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode())
        url = form.get("url", [""])[0]
        if self.path != "/api/pack":
            return self._send(404, b"404 Not Found", {"Content-Type": "text/plain"})
        if "Mozilla/" not in self.headers.get("User-Agent", ""):
            return self._send(403, b'{"error":"Automated requests are not allowed."}',
                              {"Content-Type": "application/json"})
        message = "Failed to clone repository.\nThe repository may not be public or the URL may be invalid."
        if MODE == "patched" and not url.startswith("https://"):
            message = "Invalid repository URL. Only public https:// repository URLs are allowed."
        lines = [{"type": "progress", "stage": "cache-check"}, {"type": "progress", "stage": "cloning"},
                 {"type": "error", "message": message}]
        body = "".join(json.dumps(x, separators=(",", ":")) + "\n" for x in lines)
        self._send(200, gzip.compress(body.encode()),
                   {"Content-Type": "application/x-ndjson; charset=utf-8", "Content-Encoding": "gzip"})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
