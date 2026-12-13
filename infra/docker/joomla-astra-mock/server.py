#!/usr/bin/env python3
"""Joomla! com_astra mock — F parameter SQL injection.

ASTRA_MODE:
  vuln     F is placed inside a quoted SQL string: a lone quote prints a MySQL syntax error, a doubled quote does not.
  patched  F is escaped: never an SQL error.
  always   honeypot printing a MySQL syntax error on every com_astra request (control fails -> clean).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("ASTRA_MODE", "patched")
ERR = "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version"
HOME = '<html><head><meta name="generator" content="Joomla! - Open Source Content Management" /></head><body>Home</body></html>'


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
        if u.path != "/index.php":
            return self._send(404, "Not Found")
        q = parse_qs(u.query, keep_blank_values=True)
        if q.get("option", [""])[0] != "com_astra":
            return self._send(200, HOME)
        raw = q.get("F", [""])[0]
        if MODE == "always" or (MODE == "vuln" and "'" in raw.replace("''", "")):
            return self._send(200, HOME.replace("Home", ERR))
        self._send(200, HOME.replace("Home", "Astra: 0 rows"))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
