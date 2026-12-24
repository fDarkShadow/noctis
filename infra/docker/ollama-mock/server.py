#!/usr/bin/env python3
"""Ollama API mock for CVE-2026-5757.
Modes (OLLAMA_MODE): vuln (0.13.5), patched (0.14.0), other (another product on the same routes).
For CVE-2026-103663: pull_vuln (0.34.4), pull_first (0.14.3), pull_before (0.14.2), pull_rc0 (0.35.0-rc0),
pull_patched (0.35.0).
For CVE-2025-63389: auth_vuln (0.12.3, open model list), auth_patched (0.12.4), auth_denied (0.12.3 behind
an authenticating proxy on /api/tags)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("OLLAMA_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        version = {"vuln": "0.13.5", "pull_vuln": "0.34.4", "pull_patched": "0.35.0",
                   "pull_first": "0.14.3", "pull_before": "0.14.2", "pull_rc0": "0.35.0-rc0",
                   "auth_vuln": "0.12.3", "auth_patched": "0.12.4", "auth_denied": "0.12.3"}.get(MODE, "0.14.0")
        if MODE == "other":
            if self.path == "/api/version":
                self._send(200, '{"version":"0.1.0"}', "application/json")
            else:
                self._send(200, "It works")
        elif self.path == "/":
            self._send(200, "Ollama is running", "text/plain; charset=utf-8")
        elif self.path == "/api/version":
            self._send(200, '{"version":"%s"}' % version, "application/json")
        elif self.path == "/api/tags" and MODE in ("auth_vuln", "auth_patched"):
            self._send(200, '{"models":[]}', "application/json")
        elif self.path == "/api/tags" and MODE == "auth_denied":
            self._send(401, "Unauthorized", "text/plain")
        else:
            self._send(404, "404 page not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
