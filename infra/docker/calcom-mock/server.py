#!/usr/bin/env python3
"""Cal.com mock (CVE-2025-71389). CALCOM_MODE=vuln, patched, other (not Cal.com) or errors (500 to every POST).

The replies copy those of real Next.js 15.5.4 / 15.5.7 builds.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("CALCOM_MODE", "patched")
DIGEST = '0:{"a":"$@1","f":"","b":"mockbuild"}\n1:E{"digest":"3941335181"}\n'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/auth/login":
            app = "Another app" if MODE == "other" else "Login | Cal.com"
            return self._send(200, f'<title>{app}</title><script src="/_next/static/chunks/main.js"></script>',
                              "text/html; charset=utf-8")
        self._send(404, "Not found", "text/plain")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        if MODE == "errors" or (MODE in ("vuln", "other") and "$1:a:a" in body):
            return self._send(500, DIGEST, "text/x-component")
        self._send(404, "Server action not found.", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
