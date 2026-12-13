#!/usr/bin/env python3
"""LiteRadius Dealer Locator mock — locator.php long parameter SQL injection.

LITERAD_MODE:
  vuln     long is placed unquoted in the distance query: a stray quote prints the failed query.
  patched  lat/long are validated as numbers: never a failed query.
  always   honeypot printing a failed query on every locator.php request (controls fail -> clean).
LITERAD_DIR  install folder, default "/dealers".
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("LITERAD_MODE", "patched")
DIR = os.environ.get("LITERAD_DIR", "/dealers")
ERR = "Query failed SELECT sqrt(power(1,2)) AS d, * FROM dealers WHERE 1: You have an error in your SQL syntax"
NUM = re.compile(r"^-?\d+(\.\d+)?(-0)?$")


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
        if u.path == DIR + "/index.php":
            return self._send(200, "<html><head><title>Dealer Locator</title></head><body>Find a dealer</body></html>")
        if u.path != DIR + "/locator.php":
            return self._send(404, "Not Found")
        q = parse_qs(u.query, keep_blank_values=True)
        lon = q.get("long", [""])[0]
        if MODE == "always" or (MODE == "vuln" and not NUM.match(lon)):
            return self._send(200, "<html><body>" + ERR + "</body></html>")
        self._send(200, "<html><body>0 dealers found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
