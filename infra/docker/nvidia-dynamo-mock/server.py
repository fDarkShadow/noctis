#!/usr/bin/env python3
"""NVIDIA Dynamo frontend OpenAPI document."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("DYNAMO_MODE", "patched") == "vuln"
VERSION = os.environ.get("DYNAMO_VERSION", "1.5.1" if VULN else "1.6.0")
TITLE = os.environ.get("DYNAMO_TITLE", "NVIDIA Dynamo OpenAI Frontend")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, (dict, list)):
            body, ct = json.dumps(body, separators=(",", ":")), "application/json"
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/openapi.json":
            self._send(200, {"openapi": "3.1.0", "info": {"title": TITLE, "description": "OpenAI-compatible HTTP API for NVIDIA Dynamo.",
                             "license": {"name": "Apache-2.0"}, "version": VERSION}, "servers": [{"url": "/"}], "paths": {}})
        else:
            self._send(404, "")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
