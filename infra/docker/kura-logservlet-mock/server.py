#!/usr/bin/env python3
"""Eclipse Kura web console (CVE-2024-3046), status codes as observed on the official images. Modes: vuln (5.4.1), kura50 (5.0.0),
patched (5.4.2), catchall500 (every request but the login page fails), other (not Kura)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("KURA_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ctype="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_HEAD(self):
        if MODE == "kura50" and self.path == "/admin/denali/log":
            self.send_response(200)
            self.send_header("Content-Type", "application/zip")
            self.send_header("Content-Disposition", 'attachment; filename="Kura_Logs.zip"')
            self.end_headers()
        else:
            self.do_GET()

    def do_GET(self):
        title = "Device Login" if MODE == "other" else "Eclipse Kura\u2122 Login"
        if self.path == "/admin/auth":
            self._send(200, "<html><head>\n<title>%s</title>\n</head></html>" % title)
        elif MODE == "catchall500":
            self._send(500)
        elif self.path == "/admin/denali/status":
            self._send(401)
        elif self.path == "/admin/denali/log":
            self._send(401 if MODE == "patched" else 500)
        else:
            self._send(404)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
