#!/usr/bin/env python3
"""BlueSoft RELCMS mock — search.php realtor parameter SQL injection.

RELCMS_MODE:
  vuln     realtor is placed inside a quoted SQL string: a lone quote prints a MySQL syntax error, a doubled quote
           (escaped quote) does not.
  patched  realtor is escaped: never an SQL error.
  always   honeypot printing a MySQL syntax error on every search.php request (control request fails -> clean).
RELCMS_DIR  install folder, default "/cms".
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("RELCMS_MODE", "patched")
DIR = os.environ.get("RELCMS_DIR", "/cms")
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
        if u.path == DIR + "/index.php":
            return self._send(200, '<html><body>Powered by <a href="#">BlueSoft RELCMS v2.0</a></body></html>')
        if u.path != DIR + "/search.php":
            return self._send(404, "Not Found")
        raw = parse_qs(u.query, keep_blank_values=True).get("realtor", [""])[0]
        if MODE == "always" or (MODE == "vuln" and "'" in raw.replace("''", "")):
            return self._send(200, "<html><body>" + ERR + "</body></html>")
        self._send(200, "<html><body>0 results</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
