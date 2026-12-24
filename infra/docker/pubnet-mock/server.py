#!/usr/bin/env python3
"""PubNet package upload (CVE-2025-65112). Modes (PUBNET_MODE): vuln, patched (signed URL required),
other (another API that rejects the request with its own error)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("PUBNET_MODE", "patched")
ERRORS = {
    "vuln": '{"error":{"code":"missing-package-file","message":"The package file is missing"}}',
    "patched": '{"error":{"code":"invalid-signed-url","message":"The provided signature is invalid, indicating '
               'the url has been tempered with or was used on the wrong host"}}',
    "other": '{"error":"missing file"}',
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path.startswith("/api/storage/upload"):
            self._send(400, ERRORS[MODE])
        else:
            self._send(404, "{}")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
