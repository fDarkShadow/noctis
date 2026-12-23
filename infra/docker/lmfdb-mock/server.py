#!/usr/bin/env python3
"""LMFDB knowl render mock. LMFDB_MODE: vuln (evaluates the marker) |
patched (ignores content) | other (echoes the query, no evaluation)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("LMFDB_MODE", "patched")
EXPR = "{{'noct'~'is'~(41*271)}}"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if not url.path.startswith("/knowledge/render/"):
            return self._send(404, "Not found")
        content = parse_qs(url.query).get("content", [""])[0]
        if MODE == "vuln" and content == EXPR:
            text = "<p>noctis11111</p>"
        elif MODE == "other":
            text = content
        else:
            text = "<p>The degree of a number field.</p>"
        self._send(200, '<div class="knowl"><div><div class="knowl-content">%s</div></div></div>' % text)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
