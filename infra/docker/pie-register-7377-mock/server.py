#!/usr/bin/env python3
"""Pie Register invitaion_code XSS mock (CVE-2015-7377).

PIE7377_MODE:
  vuln     GET <dir>/?page=pie-register&invitaion_code=<base64> prints the decoded code unencoded
  patched  the decoded code is HTML-escaped
  echo     honeypot: every path prints every query value and its base64 decoding unencoded
PIE7377_DIR: WordPress folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import base64
import binascii
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("PIE7377_MODE", "patched")
DIR = os.environ.get("PIE7377_DIR", "")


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
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        if MODE == "echo":
            vals = list(params.values()) + [self._b64(v) for v in params.values()]
            self._send(200, "<html><body>%s</body></html>" % " ".join(vals))
            return
        if parts.path in (DIR, DIR + "/", DIR + "/index.php") and params.get("page") == "pie-register":
            code = self._b64(params.get("invitaion_code", ""))
            if MODE != "vuln":
                code = html.escape(code)
            self._send(200, "<html><body><form><td>Activation Code :</td> <b>%s</b></form></body></html>" % code)
            return
        self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    @staticmethod
    def _b64(v):
        try:
            return base64.b64decode(v + "=" * (-len(v) % 4)).decode("utf-8", "replace")
        except (binascii.Error, ValueError):
            return ""

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
