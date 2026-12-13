#!/usr/bin/env python3
"""phpMyRealty search.php mock. REALTY_MODE: vuln (a quote in seed gives the MySQL error page), patched (seed cast),
alwayserror (every search.php request prints the error -> control suppresses)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("REALTY_MODE", "patched")
HOME = b"<html><body>Powered by phpMyRealty.com</body></html>"
ERR = (b"<html><body><h1>Critical Error</h1>You have an error in your SQL syntax; check the manual that "
       b"corresponds to your MySQL server version for the right syntax to use near ''1''' at line 1</body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path == "/index.php":
            return self._send(200, HOME)
        if u.path == "/search.php":
            v = (parse_qs(u.query).get("seed") or [""])[0]
            if MODE == "alwayserror" or (MODE == "vuln" and "'" in v):
                return self._send(200, ERR)
            return self._send(200, b"<html><body>Search results</body></html>")
        self._send(404, b"Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
