#!/usr/bin/env python3
"""PaperCut NG mock for CVE-2026-81578, replies modelled on NG 24.1.9 / 24.1.10.

PAPERCUT_MODE: vuln, patched, setup (setup wizard not finished), catchall
(answers the Home page to everything: must stay clean).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("PAPERCUT_MODE", "patched")
HOME = "<!-- Application: app-server -->\n<!-- Page: Home -->\n<title>PaperCut Login</title>PaperCut NG"
ERROR = "<!-- Application: app-server -->\n<!-- Page: Exception -->\n<title>[ERROR]</title>PaperCut NG"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, location=None):
        body = body.encode()
        self.send_response(code)
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "setup":
            return self._send(302, "", "/app?service=page/SetupAdmin")
        if self.path == "/app" or MODE == "catchall":
            return self._send(200, HOME)
        self._send(404, "Not found")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if MODE == "setup":
            return self._send(302, "", "/app?service=page/SetupAdmin")
        if MODE == "catchall":
            return self._send(200, HOME)
        if not self.headers.get("Origin"):
            return self._send(403, "Forbidden")
        if "/Home/ConfigEditor/" in self.path:
            if MODE == "vuln" and self.path.endswith("/quickFindForm"):
                return self._send(200, HOME)
            return self._send(302, "", "/app?service=page/Home")
        if "service=direct/" in self.path:
            return self._send(500, ERROR)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
