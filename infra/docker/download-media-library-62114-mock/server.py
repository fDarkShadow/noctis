#!/usr/bin/env python3
"""Mock for CVE-2025-62114 (download-media-library). DOWNLOAD_MEDIA_LIBRARY_MODE selects the behaviour."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

README = "=== Download Media Library ===\nStable tag: %s\n"
MODE = os.environ.get("DOWNLOAD_MEDIA_LIBRARY_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/wp-content/plugins/download-media-library/readme.txt" and MODE != "absent":
            self._send(200, README % ("0.3" if MODE == "patched" else "0.2.1"))
        else:
            self._send(404, "Not found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        location = "http://" + self.headers.get("Host", "x") + self.path + "&error=no-files"
        # vuln: the handler runs on mtdml_download; redirect_all: a site redirecting every POST this way.
        if (MODE == "vuln" and b"mtdml_download=" in raw) or MODE == "redirect_all":
            self._send(302, "", [("Location", location)])
        else:
            self._send(200, "<html>Home</html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
