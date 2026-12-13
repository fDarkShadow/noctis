#!/usr/bin/env python3
"""WebDepo CMS text.asp mock. WDC_MODE: vuln (quote in wood prints a MySQL error) | patched (no error) |
echo (every text.asp request prints the error -> the quote-free control suppresses it) | other (no CMS marker).
WDC_DIR: install folder, default /webdepot."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("WDC_MODE", "patched")
DIR = os.environ.get("WDC_DIR", "/webdepot")
ERR = "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if MODE == "other" or not (u.path == DIR + "/" or u.path == DIR + "/text.asp"):
            return self._send(404, "Not found")
        if u.path == DIR + "/":
            return self._send(200, "<html><body>webdepot<br>Welcome</body></html>")
        wood = (parse_qs(u.query).get("wood") or [""])[0]
        if MODE == "echo" or (MODE == "vuln" and "'" in wood):
            return self._send(200, "<html><body>" + ERR + " near ''' at line 1</body></html>")
        self._send(200, "<html><body>Text page %s</body></html>" % ("12" if wood == "12" else "?"))

    def do_POST(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
