#!/usr/bin/env python3
"""DreamBox web interface /body mode parameter XSS mock (CVE-2015-4714).

DREAMBOX4714_MODE:
  vuln     GET / shows the Enigma web interface; GET /body prints the mode parameter unencoded
  patched  the mode parameter is HTML-escaped
  echo     honeypot: every path prints every query value unencoded (no interface marks)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("DREAMBOX4714_MODE", "patched")
HOME = "<html><head><title>[Dreambox]</title></head><body><h1>Enigma Web Interface</h1></body></html>"
BODY = ("<html><head><title>[Dreambox]</title></head><body>"
        "<script>parent.setTitle('[Dreambox]<b>Zap</b>');</script>"
        "<p>zap: %s</p><h1>Enigma Web Interface</h1></body></html>")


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
        if parts.path == "/":
            self._send(200, HOME)
        elif parts.path == "/body":
            mode = params.get("mode", "")
            if MODE != "vuln":
                mode = html.escape(mode)
            self._send(200, BODY % mode)
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
