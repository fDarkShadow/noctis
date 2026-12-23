#!/usr/bin/env python3
"""AgenticSeek API surface, shaped on upstream api.py.

AGENTICSEEK_MODE:    vuln (no authentication) | patched (bearer token required)
AGENTICSEEK_VARIANT: "" | other (another FastAPI app with a /query route)
                     | host (patched releases refusing a foreign Host header)
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("AGENTICSEEK_MODE", "patched") == "vuln"
VARIANT = os.environ.get("AGENTICSEEK_VARIANT", "")
TITLE = "Search API" if VARIANT == "other" else "AgenticSeek API"
SPEC = {"openapi": "3.1.0", "info": {"title": TITLE, "version": "0.1.0"},
        "paths": {"/health": {"get": {}}, "/query": {"post": {}}}}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        data = (body if isinstance(body, str) else json.dumps(body, separators=(",", ":"))).encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if VARIANT == "host":
            return self._send(400, "Invalid host header", "text/plain")
        if self.path == "/openapi.json":
            return self._send(200, SPEC)
        if self.path == "/health":
            return self._send(200, {"status": "healthy", "version": "0.1.0"})
        self._send(404, {"detail": "Not Found"})

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if VARIANT == "host":
            return self._send(400, "Invalid host header", "text/plain")
        if self.path != "/query":
            return self._send(404, {"detail": "Not Found"})
        if not VULN and VARIANT != "other":
            # FastAPI runs the token dependency before it reports body errors
            return self._send(401, {"detail": "Missing or malformed Authorization header"})
        try:
            payload = json.loads(raw)
        except ValueError:
            payload = {}
        if VARIANT == "other":
            return self._send(422, {"detail": [{"type": "missing", "loc": ["body", "q"], "msg": "Field required"}]})
        if "query" not in payload:
            return self._send(422, {"detail": [{"type": "missing", "loc": ["body", "query"],
                                                "msg": "Field required", "input": payload}]})
        self._send(200, {"done": "true", "answer": "mock: queries are never executed"})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
