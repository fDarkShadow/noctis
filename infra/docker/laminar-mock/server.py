#!/usr/bin/env python3
"""Laminar GET /api/shared/evals/<id>/stats (CVE-2026-156142). Modes (LAMINAR_MODE): vuln (0.3.4), patched (0.3.5),
other (unrelated app: 404 then a JSON parse error)."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("LAMINAR_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _json(self, code, obj):
        body = json.dumps(obj, separators=(",", ":")).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if not (url.path.startswith("/api/shared/evals/") and url.path.endswith("/stats")):
            return self._json(404, {"error": "Not found"})
        columns = parse_qs(url.query).get("columns", [""])[0]
        if columns and MODE != "patched":
            try:
                json.loads(columns)
            except ValueError:
                return self._json(500, {"error": "Expected property name or '}' in JSON at position 1"})
        self._json(404, {"error": "Not found" if MODE == "other" else "Evaluation not found or not public"})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
