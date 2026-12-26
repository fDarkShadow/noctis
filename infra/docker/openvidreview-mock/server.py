#!/usr/bin/env python3
"""OpenVidReview upload route (CVE-2024-46054). patched = route behind a login."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("OPENVIDREVIEW_MODE", "patched")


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
        if MODE == "other":
            self._send(200, "<title>Video review</title>", "text/html")
        elif self.path == "/":
            self._send(200, '<div class="textstuff">Made by David Guv\u00e5. <p>Visit <a href="https://github.com/davidguva/OpenVidReview">source</a></div>', "text/html; charset=utf-8")
        else:
            self._send(404, "Cannot GET", "text/html")

    def do_POST(self):
        if self.path != "/upload":
            self._send(404, "Cannot POST", "text/html")
        elif MODE == "vuln":
            self._send(400, '{"message":"No file uploaded."}', "application/json")
        elif MODE == "other":
            self._send(400, '{"error":"missing file"}', "application/json")
        else:
            self._send(401, '{"message":"Unauthorized"}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
