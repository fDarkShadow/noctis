#!/usr/bin/env python3
"""PraisonAI web app (PraisonAIUI) mock: auth on /api/* vs unprefixed routes."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("PRAISONAI_MODE", "patched")
FRONT = b'<!doctype html><html lang="en"><head><script id="aiui-canonical-url"></script></head><body></body></html>'
DENIED = b'{"error":"Authorization required","hint":"Set Authorization: Bearer <token>"}'
SESSIONS = b'{"sessions":[{"id":"mock-session","title":"mock"}]}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/":
            front = b"<html><body>Another app</body></html>" if MODE == "other" else FRONT
            return self._send(200, front, "text/html; charset=utf-8")
        if path == "/api/sessions":
            # "open": authentication is not enabled at all
            return self._send(200, SESSIONS) if MODE == "open" else self._send(401, DENIED)
        if path == "/sessions":
            if MODE == "patched":
                return self._send(401, DENIED)
            return self._send(200, SESSIONS)
        self._send(404, b'{"error":"Not Found"}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
