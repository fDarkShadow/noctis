#!/usr/bin/env python3
"""Ninja Forms - File Uploads Extension readme mock: vuln 3.3.26, patched 3.3.27, other = a different plugin."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("NFU_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        title = "Ninja Forms - File Uploads Extension"
        if MODE == "other":
            title = "Some Other Plugin"
        version = "3.3.27" if MODE == "patched" else "3.3.26"
        if self.path == "/wp-content/plugins/ninja-forms-uploads/readme.txt":
            notes = version
            intro = ""
            if MODE == "lag":
                # Stable tag left behind the changelog, with non-ASCII text before it.
                notes, intro = "3.3.27", "\u00e9\u201c\u2b50 " * 40 + "\n"
            self._send(200, "=== %s ===\nContributors: x\nStable tag: %s\n\n%s== Changelog ==\n\n= %s =\n* Release\n" % (title, version, intro, notes), "text/plain; charset=utf-8")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
