#!/usr/bin/env python3
"""Mock of Arcane (CVE-2026-40242). Modes: vuln (1.17.2), patched (1.17.3, 401), other (a proxy
answering 502 to everything)."""
import os
import json
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("ARCANE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    server_version = "nginx"
    sys_version = ""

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

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "other":
            return self._send(502, "<html><body>502 Bad Gateway</body></html>", "text/html")
        if url.path != "/api/templates/fetch":
            return self._send(404, '{"status":404}')
        if MODE == "patched":
            return self._send(401, '{"title":"Unauthorized","status":401,"detail":"Unauthorized: valid authentication required"}', "application/problem+json")
        target = parse_qs(url.query).get("url", [""])[0]
        try:
            with urllib.request.urlopen(target, timeout=5) as r:
                return self._send(200, r.read())
        except Exception:
            detail = f'Failed to fetch registry: failed to fetch {target}: Get "{target}": dial tcp 127.0.0.1:1: connect: connection refused'
            return self._send(502, json.dumps({"title": "Bad Gateway", "status": 502, "detail": detail}), "application/problem+json")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
