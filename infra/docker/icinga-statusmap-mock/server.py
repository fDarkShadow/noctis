#!/usr/bin/env python3
"""Icinga classic UI statusmap.cgi layer parameter XSS mock.

ICINGA_MODE:
  vuln     <dir>/statusmap.cgi prints the layer parameter unencoded inside a single-quoted attribute
  patched  layer is HTML-encoded (quotes included)
  echo     honeypot: every path prints every query value unencoded (no Icinga marker)
ICINGA_DIR: CGI folder, default "/icinga/cgi-bin"; other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("ICINGA_MODE", "patched")
DIR = os.environ.get("ICINGA_DIR", "/icinga/cgi-bin")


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
        if parts.path != DIR + "/statusmap.cgi":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        layer = params.get("layer", "")
        if MODE != "vuln":
            layer = html.escape(layer, quote=True)
        self._send(200, "<html><head><title>Network Map</title></head><body>"
                        "<form><input type='hidden' name='layer' value='%s'></form>"
                        "<p>Icinga Core 1.3.0</p></body></html>" % layer)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
