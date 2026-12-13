#!/usr/bin/env python3
"""Image Hosting Script DPI 1.1F mock — images.php.

CVE-2009-4252: images.php prints the date parameter without encoding.
DPI_MODE: vuln (raw echo) | patched (htmlspecialchars) | catchall (every page echoes the
decoded query raw: must give no finding).
DPI_DIR: install directory prefix (default ""; e.g. "/dpi").
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("DPI_MODE", "patched")
DIR = os.environ.get("DPI_DIR", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        date = parse_qs(u.query).get("date", [""])[0]
        if MODE == "catchall":
            return self._send(200, "<html><body>Image Hosting %s</body></html>" % unquote(u.query))
        if u.path == DIR + "/images.php":
            val = date if MODE == "vuln" else html.escape(date)
            return self._send(200, "<html><body><h2>Images uploaded on %s</h2></body></html>" % val)
        self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
