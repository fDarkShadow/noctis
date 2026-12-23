#!/usr/bin/env python3
"""PraisonAI call server mock (CVE-2026-47396), from praisonai 4.6.39 / 4.6.40.

PRAISONAI_CALL_MODE: vuln, patched (4.6.40, no token set), token (vulnerable build with a token) or other.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("PRAISONAI_CALL_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/status":
            name = "Another" if MODE == "other" else "Praison AI"
            self._send(200, f"<html><body><h1>{name} Call Server is running!</h1></body></html>", "text/html")
        elif self.path != "/api/v1/agents":
            self._send(404, '{"detail":"Not Found"}')
        elif MODE == "patched":
            self._send(503, '{"detail":"CALL_SERVER_TOKEN is not configured."}')
        elif MODE == "token":
            self._send(401, '{"detail":"Unauthorized"}')
        else:
            self._send(200, '{"agents":["assistant"],"count":1,"status":"success"}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
