#!/usr/bin/env python3
"""Mock of the PraisonAI recipe server (CVE-2026-56836).

PRAISONRECIPE_MODE: vuln (4.6.58 without authentication), auth (4.6.58 with an API key), patched
(4.6.59 behind a proxy, without authentication), other (another product)."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("PRAISONRECIPE_MODE", "patched")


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

    def _json(self, code, obj):
        self._send(code, json.dumps(obj, separators=(",", ":")), "application/json")

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "other":
            return self._json(200, {"status": "healthy", "service": "recipes-api", "version": "1.0.0"})
        if path == "/health":
            return self._json(200, {"status": "healthy", "service": "praisonai-recipe-runner",
                                    "version": "4.6.59" if MODE == "patched" else "4.6.58"})
        if path == "/v1/recipes":
            if MODE == "auth":
                return self._json(401, {"error": {"code": "unauthorized", "message": "Invalid or missing API key"}})
            return self._json(200, {"recipes": []})
        return self._json(404, {"error": "Not found"})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
