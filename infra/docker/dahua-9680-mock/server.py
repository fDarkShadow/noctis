#!/usr/bin/env python3
"""Mock for CVE-2019-9680 — Dahua /web_caps/webCapsConfig unauthenticated disclosure.
DAHUA_MODE: vuln | patched (401 on the endpoint) | catchall (every URL answers the document)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("DAHUA_MODE", "patched")
DOC = '{"deviceType":"IPC-HFW4431R","vendor":"General","webCaps":{"language":["English"]}}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "catchall":
            self._send(200, DOC, "application/json")
        elif MODE == "vuln" and self.path == "/web_caps/webCapsConfig":
            self._send(200, DOC, "application/json")
        elif self.path == "/web_caps/webCapsConfig":
            self._send(401, '{"error":"unauthorized"}', "application/json")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
