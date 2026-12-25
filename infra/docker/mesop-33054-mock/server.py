#!/usr/bin/env python3
"""Mesop mock for CVE-2026-33054. Modes: vuln (1.2.2), patched (1.2.3), memory (1.2.2 with the
memory backend), catchall (same page for every request)."""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("MESOP_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0))

    def do_GET(self):
        self._send(200, "<html><body><mesop-app></mesop-app></body></html>", "text/html")

    def do_POST(self):
        body = self._body()
        if MODE == "catchall":
            self.do_GET()
            return
        if self.path != "/__ui__" or self.headers.get("Content-Type") != "text/plain":
            self._send(400, "Missing request payload")
            return
        token_has_nul = b"noctis\x00x" in base64.b64decode(body)
        error = {
            "vuln": "embedded null byte",
            "patched": "Invalid state token.",
            "memory": "Token not found in state session backend.",
        }[MODE]
        if not token_has_nul:
            error = "unexpected request"
        # UiResponse.error: ServerError { exception: <message> }
        inner = bytes([0x0A, len(error)]) + error.encode()
        payload = base64.b64encode(bytes([0x12, len(inner)]) + inner).decode()
        self._send(200, f"data: {payload}\n\ndata: <stream_end>\n\n", "text/event-stream")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
