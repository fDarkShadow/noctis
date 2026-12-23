#!/usr/bin/env python3
"""Movable Type wizard mock under /mt. MT_MODE: vuln | vuln_advanced | patched | removed (wizard deleted) | other."""
import os

from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("MT_MODE", "patched")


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

    def do_GET(self):
        version = "9.3.2" if MODE == "patched" else "9.3.1"
        if self.path != "/mt/mt-wizard.cgi" or MODE == "removed":
            return self._send(404, "Not found")
        title = "Setup" if MODE == "other" else "Configuration File Exists | Movable Type" + (" Advanced" if MODE == "vuln_advanced" else "")
        self._send(200, '<html><head><link rel="stylesheet" href="/mt/mt-static/css/admin2025/mt.css?v=%s">'
                        '<title>%s</title></head><body></body></html>' % (version, title))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
