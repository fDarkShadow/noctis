#!/usr/bin/env python3
"""StorageGRID GET /api/versions. SG_MODE: vuln (11.7) | patched (11.8). LAB_MODE=other: a list without the envelope."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("SG_MODE", "patched") == "vuln"
OTHER = os.environ.get("LAB_MODE") == "other"
DATA = [2, 3] if VULN or OTHER else [2, 3, 4]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path == "/api/versions":
            code = 200
            if OTHER:
                doc = {"apiVersion": "3.0", "data": DATA}
            else:
                doc = {"responseTime": "2026-01-10T10:00:00.000Z", "status": "success",
                       "apiVersion": "%d.0" % max(DATA), "data": DATA}
        else:
            code, doc = 404, {"status": "error"}
        body = json.dumps(doc).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
