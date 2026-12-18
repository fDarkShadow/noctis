#!/usr/bin/env python3
"""Harmonic NSG 9000 device web interface detected mock (no CVE).

NSG9000_MODE
  vuln     every path answers with its marker reply
  only<N>  only path N (0-based) answers (each NASL path is detected independently)
  patched  nothing answers (404)
  partial  same paths answer without the markers (FP guard)
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("NSG9000_MODE", "patched")
ROUTES = json.loads("[\n {\n  \"path\": \"/\",\n  \"status\": 401,\n  \"headers\": {\n   \"WWW-Authenticate\": \"Basic realm=\\\"NSG9000\\\"\"\n  },\n  \"page\": \"Unauthorized\",\n  \"partial\": {\n   \"status\": 401,\n   \"headers\": {\n    \"WWW-Authenticate\": \"Basic realm=\\\"router\\\"\"\n   },\n   \"page\": \"Unauthorized\"\n  }\n }\n]")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers):
        body = body.encode()
        self.send_response(code)
        for k, v in headers.items():
            self.send_header(k, v)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        for i, r in enumerate(ROUTES):
            if path != r["path"]:
                continue
            if MODE == "vuln" or MODE == "only%d" % i:
                return self._send(r["status"], r["page"], r["headers"])
            if MODE == "partial":
                p = r["partial"]
                return self._send(p["status"], p["page"], p["headers"])
        self._send(404, "Not found", {})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
