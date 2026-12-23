#!/usr/bin/env python3
"""phpVMS legacy importer mock (CVE-2026-42569): vuln, patched (routes removed), other (catch-all site)."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")

IMPORTER = """<!DOCTYPE html><html><head><title>Import Configuration - installer</title></head><body>
<form method="post" action="http://localhost/importer/config">
<p>Enter the database information for your legacy phpVMS installation</p></form></body></html>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "other":
            return self._send(200, "<html><head><title>Import Configuration</title></head></html>")
        if MODE == "vuln" and self.path == "/importer":
            return self._send(200, IMPORTER)
        self._send(404, "<html><head><title>Page Not Found - phpVMS</title></head></html>")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
