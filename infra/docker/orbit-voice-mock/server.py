#!/usr/bin/env python3
"""Schmitech ORBIT voice WebSocket (CVE-2026-152635). ORBIT_MODE: vuln (no key check, an unknown adapter
fails with 500), patched (API key required), nokeys (patched, API keys disabled) or other (another server)."""
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("ORBIT_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/voice/status":
            if MODE == "patched":
                return self._send(401, json.dumps({"detail": "Invalid or missing API key"}), "application/json")
            if MODE == "other":
                return self._send(200, json.dumps({"available": True}), "application/json")
            body = {"available": True, "adapters": [], "websocket_endpoint": "/ws/voice/{adapter_name}"}
            return self._send(200, json.dumps(body, separators=(",", ":")), "application/json")
        if path.startswith("/ws/voice/") and self.headers.get("Upgrade", "").lower() == "websocket":
            self.close_connection = True
            if MODE == "patched":
                return self._send(401, '{"type":"error","message":"API key is required"}', "application/json")
            if MODE == "nokeys":
                return self._send(404, '{"type":"error","message":"Adapter not found"}', "application/json")
            return self._send(500, "Internal Server Error", headers=[("Connection", "close")])
        self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
