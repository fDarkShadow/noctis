#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# Apache Aurora scheduler (CVE-2024-27905), replies as observed on 0.22.0.
# vuln = authentication enabled (Shiro reads rememberMe on /api); vuln_old = 0.8-0.12 layout; patched = no authentication; other = another Shiro app.
MODE = os.environ.get("AURORA_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain", headers=()):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers: self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        title, image = ("Aurora", "/assets/images/aurora.png") if MODE != "other" else ("Portal", "/logo.png")
        reset = []
        if MODE in ("vuln", "vuln_old", "other") and "rememberMe=" in self.headers.get("Cookie", ""):
            reset = [("Set-Cookie", "rememberMe=deleteMe; Path=/; Max-Age=0")]
        if self.path == "/" and MODE == "vuln_old":
            self._send(200, "<html><body><a href='/scheduler'>scheduler</a></body></html>", "text/html")
        elif self.path in ("/", "/scheduler"):
            self._send(200, "<!doctype html><html><head><link rel='icon' href='%s'/><title>%s</title></head></html>" % (image, title), "text/html")
        elif self.path == "/api":
            self._send(200, "", "text/plain", reset)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
