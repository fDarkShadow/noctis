#!/usr/bin/env python3
"""RM SafetyNet Plus /cgi-bin/snpfiltered.pl?t=c&u=<value> reflected XSS mock.

RMSN_MODE:
  vuln     the u parameter is printed unescaped
  patched  the u parameter is HTML-escaped
  echo     honeypot: every .pl path under /cgi-bin returns a SafetyNet-looking page reflecting u
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("RMSN_MODE", "patched")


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
    def _page(u):
        return ("<html><head><title>RM SafetyNet Plus</title></head><body>"
                "<p>The page you requested has been filtered: %s</p></body></html>" % u)

    def do_GET(self):
        p = urlsplit(self.path)
        u = dict(parse_qsl(p.query, keep_blank_values=True)).get("u", "")
        if MODE == "echo" and p.path.startswith("/cgi-bin/") and p.path.endswith(".pl"):
            return self._send(200, self._page(u))
        if p.path != "/cgi-bin/snpfiltered.pl":
            return self._send(404, "Not found")
        self._send(200, self._page(u if MODE == "vuln" else html.escape(u, quote=True)))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
