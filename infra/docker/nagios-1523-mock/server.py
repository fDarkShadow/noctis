#!/usr/bin/env python3
"""Nagios statusmap.cgi layer parameter XSS mock (CVE-2011-1523).

NAGIOS_MODE:
  vuln     <dir>/statusmap.cgi?layer=X prints X raw inside a single-quoted attribute
  patched  X is HTML-encoded
  echo     honeypot: every path prints the whole request back raw
NAGIOS_DIR: CGI folder, default "/nagios/cgi-bin"; other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("NAGIOS_MODE", "patched")
DIR = os.environ.get("NAGIOS_DIR", "/nagios/cgi-bin")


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
        path = unquote(parts.path)
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % unquote(self.path))
        elif path == DIR + "/statusmap.cgi":
            layer = parse_qs(parts.query).get("layer", [""])[0]
            shown = layer if MODE == "vuln" else html.escape(layer)
            self._send(200, "<html><body><h1>Network Map</h1><form><input type='hidden' name='layer' value='%s'></form></body></html>" % shown)
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
