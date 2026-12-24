#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve   # provided by noctis/py-mock-base

MODE = os.environ.get("MEDIACRUSH_MODE", "patched")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body="", ct="text/html", location=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/":
            title = "Other host" if MODE == "other" else "MediaCrush"
            return self._send(200, '<title>%s</title><script>window.max_file_size = "52428800";</script>' % title)
        self._send(404, "Not found")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.path != "/api/upload/file":
            return self._send(404, "Not found")
        if MODE in ("vuln", "other"):
            return self._send(400, "<title>400 Bad Request</title>")
        self._send(401, "Authentication required")

if __name__ == "__main__":
    serve(Handler, HTTPServer)   # HTTP:80 + HTTPS:443 (cert from the base image)
