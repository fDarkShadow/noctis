#!/usr/bin/env python3
"""BentoML service mock (CVE-2025-27520). BENTOML_MODE=vuln (1.4.2), patched (1.4.3) or other."""
import json
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("BENTOML_MODE", "patched")
VERSION = "1.4.2" if MODE == "vuln" else "1.4.3"
PICKLE = "application/vnd.bentoml+pickle"


class Handler(BaseHTTPRequestHandler):
    server_version = "BentoML Service/Summ"
    sys_version = ""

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
            route = {"name": "summarize", "route": "/summarize",
                     "input": {"properties": {"text": {"type": "string"}}, "required": ["text"]}}
            return self._send(200, json.dumps({"name": "Summ", "type": "service", "routes": [route]}))
        self._send(404, "Not found", "text/plain")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        if self.path != "/summarize" or (self.headers.get("Content-Type") or "") != PICKLE:
            return self._send(404, "Not found", "text/plain")
        if MODE != "vuln":
            return self._send(415, json.dumps([{"error": PICKLE + " is not allowed in main server"}]))
        if body == ").":
            return self._send(400, '{"error":"1 validation error for Input","detail":[]}')
        url = re.search(r"urlopen\n\(V(\S+)\n", body)
        if url:
            urllib.request.urlopen(url.group(1), timeout=5).read()
        self._send(500, '{"error":"An unexpected error has occurred, please check the server log."}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
