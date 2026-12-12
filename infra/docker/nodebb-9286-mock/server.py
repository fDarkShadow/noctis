#!/usr/bin/env python3
"""NodeBB /outgoing url parameter XSS mock (CVE-2015-9286).

NODEBB9286_MODE:
  vuln     /outgoing?url=<v> writes <v> unencoded into the page
  patched  the value is HTML-encoded
  echo     honeypot: every query parameter of every path is echoed unencoded (the witness must discard it)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("NODEBB9286_MODE", "patched")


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
        q = parse_qsl(parts.query, keep_blank_values=True)
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % " ".join(v for _, v in q))
        elif parts.path == "/outgoing":
            url = next((v for k, v in q if k == "url"), "")
            shown = url if MODE == "vuln" else html.escape(url)
            self._send(200, "<html><body><h1>Redirecting</h1><p>%s</p></body></html>" % shown)
        else:
            self._send(404, "<html><body>Not found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
