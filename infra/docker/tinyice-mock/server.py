#!/usr/bin/env python3
"""TinyIce /webrtc/source-offer (CVE-2026-45327). patched: 2.5.0 source password gate."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("TINYICE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(length)
        path, _, query = self.path.partition("?")
        ct = "text/plain; charset=utf-8"
        if MODE == "catchall":
            self._send(400, "mount query param required\n", ct)
        elif path != "/webrtc/source-offer":
            self._send(404, "404 page not found\n", ct)
        elif "mount=" not in query:
            self._send(400, "mount query param required\n", ct)
        elif MODE == "patched":
            self._send(401, "Unauthorized\n", ct)
        else:
            self._send(400, "invalid character 'o' in literal null (expecting 'u')\n", ct)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
