#!/usr/bin/env python3
"""Cisco Collaboration Server 5 login page mock — CVE-2010-0641 (dest parameter XSS).

CISCOCS_MODE:
  vuln     LoginPage.jhtml prints the dest parameter unencoded
  patched  dest is HTML-encoded
  echo     honeypot: every path prints every query value unencoded (no Cisco text)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("CISCOCS_MODE", "patched")
LOGIN = "/webline/html/admin/wcs/LoginPage.jhtml"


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
            self._send(200, "<html><body>%s</body></html>" % " ".join(params.values()))
            return
        if parts.path != LOGIN:
            self._send(404, "Not found")
            return
        dest = params.get("dest", "")
        if MODE != "vuln":
            dest = html.escape(dest)
        self._send(200, "<html><head><title>Login</title></head><body><h1>Cisco Administration Log In</h1>"
                        '<form><input type="hidden" name="dest" value="%s"></form></body></html>' % dest)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
