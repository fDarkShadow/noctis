#!/usr/bin/env python3
"""Lotus Domino /?OpenServer mock. DOMINO_OS_MODE: vuln (/?OpenServer lists the databases), patched (plain page),
echo (every query string returns the listing -> control suppresses)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("DOMINO_OS_MODE", "patched")
LISTING = (b"<html><!-- Lotus-Domino (Release 8.5) --><body><img src=\"/icons/abook.gif\"> names.nsf</body></html>\n")
HOME = b"<html><body>Welcome</body></html>\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body=b""):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if path == "/":
            if MODE == "echo" or (MODE == "vuln" and query == "OpenServer"):
                return self._send(200, LISTING)
            return self._send(200, HOME)
        self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
