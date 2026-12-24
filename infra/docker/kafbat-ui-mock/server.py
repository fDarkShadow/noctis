#!/usr/bin/env python3
"""Kafbat UI (CVE-2025-49127): vuln 1.0.0 open with DYNAMIC_CONFIG, patched 1.1.0, static (no dynamic config), auth (login form), other (Provectus build)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("KAFBAT_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        ver = "v1.1.0" if MODE == "patched" else "v1.0.0"
        group = "com.provectus" if MODE == "other" else "io.kafbat.ui"
        if path == "/actuator/info":
            self._send(200, '{"build":{"artifact":"api","name":"api","version":"%s","group":"%s"}}' % (ver, group), "application/json")
        elif path == "/api/info" and MODE == "auth":
            self.send_response(302)
            self.send_header("Location", "/login")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif path == "/api/info":
            features = "" if MODE == "static" else '"DYNAMIC_CONFIG"'
            self._send(200, '{"enabledFeatures":[%s],"build":{"version":"%s"}}' % (features, ver), "application/json")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
