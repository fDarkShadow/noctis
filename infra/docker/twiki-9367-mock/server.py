#!/usr/bin/env python3
"""TWiki WebSearch scope parameter XSS mock (CVE-2014-9367).

TW9367_MODE:
  vuln     <dir>/view/TWiki/WebSearch prints the scope parameter unencoded inside a script block
  patched  scope is HTML-encoded
  echo     honeypot: every path prints every query value unencoded (no TWiki footer)
TW9367_DIR: bin folder, default "/twiki/bin"; other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("TW9367_MODE", "patched")
DIR = os.environ.get("TW9367_DIR", "/twiki/bin")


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
        if parts.path == DIR + "/view/TWiki/WebSearch":
            scope = params.get("scope", "")
            if MODE != "vuln":
                scope = html.escape(scope, quote=True)
            self._send(200, "<html><head><style>.scope{content:'%s'}</style></head><body>"
                            "<p>WebSearch</p><p>Powered by TWiki</p></body></html>" % scope)
            return
        self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
