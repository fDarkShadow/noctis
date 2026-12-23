#!/usr/bin/env python3
"""APITable mock (CVE-2026-84485), replies copied from the official backend-server image.

APITABLE_MODE: vuln (internal search needs no login), patched (both searches need a login),
other (a server answering 200 success to every path).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("APITABLE_MODE", "patched")
OK = '{"success":true,"code":200,"message":"SUCCESS","data":[]}'
DENIED = '{"success":false,"code":201,"message":"Unauthorized or access invalid","data":null}'
MISSING = '{"success":false,"code":203,"message":"Resources do not exist","data":null}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "other":
            body = OK
        elif path == "/api/v1/internal/org/loadOrSearch":
            body = OK if MODE == "vuln" else DENIED
        elif path == "/api/v1/org/loadOrSearch":
            body = DENIED
        else:
            body = MISSING
        data = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
