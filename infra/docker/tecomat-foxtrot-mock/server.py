#!/usr/bin/env python3
"""Tecomat Foxtrot (SoftPLC) web login mock (no CVE).

FOXTROT_MODE
  vuln     the account <digit>/<digit> (default digit 3) logs in: 302 to /index.xml
  patched  no default account, every login stays on the login page
  blanket  honeypot: every login is answered with a redirect to /index.xml
FOXTROT_DIGIT  the working digit in vuln mode, default "3"
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("FOXTROT_MODE", "patched")
DIGIT = os.environ.get("FOXTROT_DIGIT", "3")
LOGIN = "<?xml version=\"1.0\"?><html><body>SoftPLC login</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/xml")
        self.send_header("Content-Length", str(len(body)))
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if urlsplit(self.path).path == "/syswww/login.xml":
            return self._send(200, LOGIN, [("Set-Cookie", "SoftPLC=abc123def456; path=/")])
        self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(n).decode("latin-1"), keep_blank_values=True)
        if urlsplit(self.path).path != "/syswww/login.xml":
            return self._send(404, "Not found")
        user = (form.get("USER") or [""])[0]
        pw = (form.get("PASS") or [""])[0]
        ok = MODE == "blanket" or (MODE == "vuln" and user == DIGIT and pw == DIGIT)
        if ok:
            host = self.headers.get("Host", "localhost")
            return self._send(302, "", [("Location", "http://%s/index.xml" % host)])
        self._send(200, LOGIN)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
