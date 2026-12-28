#!/usr/bin/env python3
"""Chamilo home page, changelog and OpenID login (CVE-2024-50337).

CHAMILO_MODE: vuln (1.11.26, fetches the posted openid_url) | patched (1.11.28, ignores a post without form token).
MOCK_MODE: (empty) | noopenid (OpenID authentication off) | other (catch-all site that is not Chamilo)
"""
import os
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("CHAMILO_MODE", "patched") == "vuln"
MODE = os.environ.get("MOCK_MODE", "")
VERSION = "1.11.26" if VULN else "1.11.28"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _home(self):
        form = ""
        if MODE != "noopenid":
            form = '<form method="post" name="openid_login"><input type="text" name="openid_url" class="openid_input"></form>'
        self._send(200, f"<html><head><title>Chamilo</title></head><body>{form}<footer>Powered by Chamilo</footer></body></html>")

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "other":
            self._send(200, "<html><body>Welcome.</body></html>")
        elif path == "/index.php":
            self._home()
        elif path == "/documentation/changelog.html":
            self._send(200, f"<html><body><h1>Chamilo {VERSION} - Test, 1st of May, 2024</h1></body></html>")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        target = parse_qs(data).get("openid_url", [""])[0]
        if VULN and MODE == "" and urlsplit(self.path).path == "/index.php" and target.startswith("http://"):
            try:
                urllib.request.urlopen(target, timeout=5).read(100)
            except OSError:
                pass
            return self._send(200, "Sorry, that is not a valid OpenID. Please ensure you have spelled your ID correctly.")
        if urlsplit(self.path).path == "/index.php":
            return self._home()
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
