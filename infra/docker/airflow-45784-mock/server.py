#!/usr/bin/env python3
"""Apache Airflow mock (CVE-2024-45784): /api/v1/version and /health.

vuln: 2.10.2. patched: 2.10.3. other: another product with a version API but no Airflow /health."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("AIRFLOW_MODE", "patched")
VERSION = "2.10.3" if MODE == "patched" else "2.10.2"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/api/v1/version":
            return self._send(200, '{\n  "git_version": ".release:35087d7d",\n  "version": "%s"\n}\n' % VERSION,
                              "application/json")
        if path == "/health" and MODE != "other":
            return self._send(200, '{"metadatabase": {"status": "healthy"}, "scheduler": {"status": "healthy"}}',
                              "application/json")
        return self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
