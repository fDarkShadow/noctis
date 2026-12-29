#!/usr/bin/env python3
"""YouTrack config API. Modes: vuln, patched, patched_2026, other, vuln_2024, patched_2024."""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("YOUTRACK_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        if not isinstance(body, str):
            body = json.dumps(body, separators=(",", ":"))
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        try:
            return json.loads(raw or b"{}")
        except ValueError:
            return {}

    def do_GET(self):
        path = urlsplit(self.path).path
        build = {"patched": ("2025.3", "161254"), "patched_2026": ("2026.1", "14042"),
                 "vuln_2024": ("2024.3", "51000"), "patched_2024": ("2024.3", "51866")}.get(MODE, ("2025.3", "160480"))
        name = "Tracker" if MODE == "other" else "YouTrack"
        if path == "/":
            self._send(200, "<!DOCTYPE html><html><head><title>%s</title></head></html>" % name, "text/html")
        elif path == "/api/config":
            self._send(200, {"version": build[0], "build": build[1], "$type": "AppConfig"})
        else:
            self._send(404, {"error": "Not Found"})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
