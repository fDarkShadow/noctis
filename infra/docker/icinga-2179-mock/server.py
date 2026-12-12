#!/usr/bin/env python3
"""Icinga classic UI config.cgi expand parameter XSS mock (CVE-2011-2179).

ICINGA_MODE:
  vuln     <dir>/config.cgi prints the expand parameter unencoded, inside an Icinga page
  patched  expand is HTML-encoded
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
        if parts.path != DIR + "/config.cgi":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        expand = params.get("expand", "")
        if MODE != "vuln":
            expand = html.escape(expand)
        self._send(200, "<html><head><title>Icinga Configuration</title></head><body>"
                        "<p>Object type: %s</p><p>Icinga Core 1.4.0</p></body></html>" % expand)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
