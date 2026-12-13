#!/usr/bin/env python3
# Mock for the phpList forward page (lists/?p=forward&uid=...&mid=...).
#
# PL_MODE
#   vuln    : mid 7 answers the forward page with the message subject (any uid).
#   patched : the forward page demands a valid subscriber id (no subject).
#   other   : the forward page text is missing from the reply.
# PL_DIR  install folder, default "" (web root); other paths answer 404.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("PL_MODE", "patched")
DIR = os.environ.get("PL_DIR", "")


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
        parts = urlsplit(self.path)
        q = dict(parse_qsl(parts.query, keep_blank_values=True))
        if parts.path.rstrip("/") != DIR + "/lists":
            return self._send(404, "<html><body>Not found</body></html>")
        if q.get("p") != "forward":
            return self._send(200, "<html><body>phpList subscribe page</body></html>")
        if MODE == "vuln" and q.get("mid") == "7":
            return self._send(200, "<html><body><h2>Forwarding the message with subject Monthly newsletter</h2></body></html>")
        if MODE == "other" and q.get("mid") == "7":
            return self._send(200, "<html><body>Forward a message</body></html>")
        self._send(200, "<html><body>Sorry, you need to be a valid subscriber to forward a message</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
