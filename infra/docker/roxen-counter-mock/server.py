#!/usr/bin/env python3
"""Roxen Challenger counter module mock (no CVE).

GET /counter/1/n/n/0/3/5/0/a/123.gif  ->  GIF counter image

ROXC_MODE
  vuln     Server: Roxen; the counter path returns image/gif (GIF89a), other paths 404
  patched  Server: Roxen; the counter module is absent (404)
  echo     honeypot: Server: Roxen, every path returns a GIF
  other    GIF counter served by a non-Roxen server (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("ROXC_MODE", "patched")
GIF = b"GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff!\xf9\x04\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;"


class Handler(BaseHTTPRequestHandler):
    server_version = "Roxen/5.0"
    sys_version = ""

    def log_message(self, *args):
        pass

    def version_string(self):
        return "Server-Placeholder"

    def _send(self, code, body, ct, server):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code, None)
        self.send_header("Server", server)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def send_response(self, code, message=None):
        self.log_request(code)
        self.send_response_only(code, message)

    def do_GET(self):
        path = urlsplit(self.path).path
        server = "Foo/1.0" if MODE == "other" else "Roxen/5.0"
        if MODE == "echo" or (MODE in ("vuln", "other") and path == "/counter/1/n/n/0/3/5/0/a/123.gif"):
            return self._send(200, GIF, "image/gif", server)
        self._send(404, "Not found", "text/plain", server)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
