#!/usr/bin/env python3
"""Sophos UTM path reflected XSS mock (CVE-2016-2046).

SOPHOS2046_MODE:
  vuln     the error page writes the percent-decoded request path into a script string, unencoded
  patched  the error page does not include the path
  echo     honeypot: the page echoes the raw request line (still percent-encoded)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("SOPHOS2046_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "vuln":
            self._send(404, '<html><body><script>var u = "%s";</script>Sophos UTM</body></html>' % unquote(self.path))
        elif MODE == "echo":
            self._send(404, "<html><body>Not found: %s</body></html>" % self.path)
        else:
            self._send(404, "<html><body>Sophos UTM: not found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
