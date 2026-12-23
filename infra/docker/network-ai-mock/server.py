#!/usr/bin/env python3
# Network-AI A2A server (CVE-2026-120314), answers recorded from 5.15.4 and 5.15.5.
# NA_MODE: vuln (no secret), patched (secret), othera2a (open A2A server without the Network-AI
# error form), echo (reflects the request).
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("NA_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/.well-known/agent.json":
            return self._send(404, '{"error":"not found"}')
        schemes = ["bearer"] if MODE == "patched" else []
        self._send(200, json.dumps({"name": "demo", "version": "1.0.0",
                                    "capabilities": {"streaming": False, "stateTransitionHistory": False},
                                    "taskEndpoint": "/tasks", "authentication": {"schemes": schemes}},
                                   separators=(",", ":")))

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if MODE == "patched":
            return self._send(401, '{"error":"unauthorized"}')
        if MODE == "echo":
            return self._send(200, body)
        message = "Method not found"
        if MODE == "vuln":
            message += ": " + json.loads(body)["method"]
        self._send(200, json.dumps({"jsonrpc": "2.0", "id": 1, "error": {"code": -32601, "message": message}}))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
