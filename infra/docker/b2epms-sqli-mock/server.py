#!/usr/bin/env python3
"""b2ePMS post_msg.php mock. B2E_MODE: vuln (a quote in phone_number gives the MySQL error),
patched (value cast), alwayserror (every post_msg POST prints the error -> control suppresses)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("B2E_MODE", "patched")
HOME = b"<html><head><title>b2ePMS</title></head><body>New Phone Message</body></html>"
ERR = b"<html><body>You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near '''' at line 1</body></html>"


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
        self._send(404, b"Not found")

    def do_POST(self):
        u = urlsplit(self.path)
        n = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(n).decode("latin-1"))
        if u.path == "/post_msg.php":
            v = (form.get("phone_number") or [""])[0]
            if MODE == "alwayserror" or (MODE == "vuln" and "'" in v):
                return self._send(200, ERR)
            return self._send(200, b"<html><body>Message sent</body></html>")
        self._send(404, b"Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
