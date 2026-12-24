#!/usr/bin/env python3
"""BentoML service mock (CVE-2025-54381). BENTOML_MODE=vuln (1.4.18), patched (1.4.19) or other."""
import json
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("BENTOML_MODE", "patched")
VERSION = "1.4.18" if MODE == "vuln" else "1.4.19"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "other":
            return self._send(404, "Not found", "text/plain")
        if self.path == "/docs.json":
            badge = f"https://img.shields.io/badge/BentoML-{VERSION}-informational"
            doc = {"openapi": "3.0.2", "info": {"title": "Summ", "description": f"[![pypi_status]({badge})]"}}
            return self._send(200, json.dumps(doc, separators=(",", ":")))
        if self.path == "/schema.json":
            routes = [
                {"name": "predict", "route": "/predict",
                 "input": {"properties": {"text": {"type": "string"}}, "required": ["text"]}},
                {"name": "size", "route": "/size",
                 "input": {"properties": {"file": {"format": "binary", "type": "file"}}, "required": ["file"]}},
            ]
            return self._send(200, json.dumps({"name": "Summ", "type": "service", "routes": routes}))
        self._send(404, "Not found", "text/plain")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        url = re.search(r'name="file"\r\n\r\n(\S+)\r\n', body)
        if MODE != "vuln" or self.path != "/size" or not url:
            return self._send(500, '{"error":"An unexpected error has occurred, please check the server log."}')
        with urllib.request.urlopen(url.group(1), timeout=5) as resp:
            data = resp.read(65536)
        self._send(200, str(len(data)))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
