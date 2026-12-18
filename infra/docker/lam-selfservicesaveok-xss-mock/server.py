#!/usr/bin/env python3
"""LDAP Account Manager templates/login.php selfserviceSaveOk reflected XSS mock.

LAMX_MODE:
  vuln     login.php writes selfserviceSaveOk into the page unescaped
  patched  the value is HTML-escaped
  echo     honeypot: every .php under /lam/templates reflects the value (named product page)
LAMX_DIR: application folder, default "/lam".
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("LAMX_MODE", "patched")
DIR = os.environ.get("LAMX_DIR", "/lam")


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

    @staticmethod
    def _page(v):
        return ('<html><head><title>LDAP Account Manager</title></head><body>'
                '<div class="msg">%s</div><h1>LDAP Account Manager</h1></body></html>' % v)

    def do_GET(self):
        u = urlsplit(self.path)
        v = dict(parse_qsl(u.query, keep_blank_values=True)).get("selfserviceSaveOk", "")
        base = DIR + "/templates/"
        if MODE == "echo" and u.path.startswith(base) and u.path.endswith(".php"):
            return self._send(200, self._page(v))
        if u.path != base + "login.php":
            return self._send(404, "Not found")
        self._send(200, self._page(v if MODE == "vuln" else html.escape(v, quote=True)))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
