#!/usr/bin/env python3
"""Axigen WebAdmin login page."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("AXIGEN_MODE", "patched") == "vuln"
VERSION = os.environ.get("AXIGEN_VERSION", "10.6.42" if VULN else "10.7.6")
TITLE = os.environ.get("AXIGEN_TITLE", "Axigen&nbsp;WebAdmin")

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
        if self.path in ("/", "/install"):
            self._send(200, "<!DOCTYPE html>\n<html><head>\n    <title>" + TITLE + "</title>\n    <!--WebAdmin version: " + VERSION + "-->\n</head><body></body></html>\n")
        else:
            self._send(404, "Not Found")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
