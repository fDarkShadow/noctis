#!/usr/bin/env python3
"""Leemons public library file route refusal."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("LEEMONS_MODE", "patched") == "vuln"
OTHER = os.environ.get("LEEMONS_OTHER") == "1"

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
        if VULN and self.path.startswith("/api/v1/leebrary/file/public/"):
            self._send(403, {"name": "LeemonsError", "code": 403, "type": "LEEMONS_ERROR",
                             "message": "You do not have permissions to view this file",
                             "pluginName": "assets" if OTHER else "leebrary", "pluginVersion": 1, "httpStatusCode": 403})
        else:
            self._send(404, {"name": "NotFoundError", "message": "Not found", "code": 404})

if __name__ == "__main__":
    serve(Handler, HTTPServer)
