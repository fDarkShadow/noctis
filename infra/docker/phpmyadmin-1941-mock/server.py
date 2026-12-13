#!/usr/bin/env python3
"""phpMyAdmin url.php open redirect mock (CVE-2011-1941).

PMA_MODE: vuln (url.php redirects 302 to the url parameter) | patched (url.php answers 200 without
redirecting, as 3.4.1+ does for unknown referrers) | everywhere (decoy: every path redirects)
PMA_DIR: install directory, default "/phpmyadmin"; "/" = web root; other paths answer 404
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("PMA_MODE", "patched")
DIR = os.environ.get("PMA_DIR", "/phpmyadmin").rstrip("/")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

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
        parts = urlsplit(self.path)
        url = dict(parse_qsl(parts.query)).get("url", "")
        if MODE == "everywhere":
            self._send(302, "", url or "/")
        elif parts.path != DIR + "/url.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
        elif MODE == "vuln" and url:
            self._send(302, "", url)
        else:
            self._send(200, "<html><body>phpMyAdmin</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
