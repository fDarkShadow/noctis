#!/usr/bin/env python3
"""Node.js-style HTTP API that decompresses Content-Encoding: br request bodies (CVE-2026-111497).

The memory corruption itself is NOT simulated; the mock only reproduces what a scanner can see:
a runtime version on /version and whether the server decodes a Brotli request body.

BROTLI_MODE:
  vuln     advertises Node v22.23.0 (before 22.23.4)
  patched  advertises Node v22.23.4 (fixed)
BROTLI_BR (how request bodies with Content-Encoding: br are handled):
  decode   valid stream -> 200/404, malformed stream -> 400   (default)
  reject   any br body -> 415 (no Brotli support)
  ignore   any br body -> 200 (body never read)
BROTLI_VERSION overrides the advertised version.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("BROTLI_MODE", "patched")
BR = os.environ.get("BROTLI_BR", "decode")
VERSION = os.environ.get("BROTLI_VERSION") or ("22.23.0" if MODE == "vuln" else "22.23.4")
# Brotli stream of "{}" (RFC 7932 uncompressed-free encoding as produced by the reference encoder).
VALID = {bytes.fromhex("8b00807b7d03")}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("X-Powered-By", "Express")
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/version":
            self._send(200, '{"node":"v%s"}' % VERSION)
        elif self.path in ("/", "/api", "/upload"):
            self._send(200, '{"status":"ok"}')
        else:
            self._send(404, '{"error":"not found"}')

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        data = self.rfile.read(n) if n else b""
        if self.headers.get("Content-Encoding", "").lower() == "br":
            if BR == "reject":
                self._send(415, '{"error":"unsupported content encoding"}')
                return
            if BR == "decode" and data not in VALID:
                self._send(400, '{"error":"invalid brotli stream"}')
                return
        self._send(200 if self.path in ("/", "/api", "/upload") else 404, '{"received":true}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
