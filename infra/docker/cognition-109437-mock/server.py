#!/usr/bin/env python3
# Mock for Cognition CVE-2026-109437: the FastAPI schema names the product and release.
# COGNITION_MODE: vuln (0.12.0) | patched (0.13.0) | other (an unrelated app also
# titled "Cognition", FastAPI default version 0.1.0).
import base64
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("COGNITION_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, obj):
        self._send(code, json.dumps(obj, separators=(",", ":")))

    def do_GET(self):
        if self.path != "/openapi.json":
            self._json(404, {"detail": "Not Found"})
            return
        title, desc = "Cognition", "AI-powered coding assistant"
        if MODE == "other":
            desc = "Stock service"
        version = {"patched": "0.13.0", "other": "0.1.0"}.get(MODE, "0.12.0")
        self._json(200, {"openapi": "3.1.0", "info": {"title": title, "description": desc, "version": version}, "paths": {"/sessions": {}}})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
