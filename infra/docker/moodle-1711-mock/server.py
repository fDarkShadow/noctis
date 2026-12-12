#!/usr/bin/env python3
"""Moodle post.php reply XSS mock (CVE-2004-1711).

MOODLE1711_MODE:
  vuln     /post.php?reply=<v> writes <v> unencoded into the result page
  patched  the value is HTML-encoded
  echo     honeypot: every query parameter of every path is echoed unencoded (the witness must discard it)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("MOODLE1711_MODE", "patched")


FOOT = "<div>Moodle</div>"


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
            self._send(200, "<html><body>%s %s</body></html>" % (" ".join(v for _, v in q), FOOT))
        elif parts.path == "/post.php":
            url = next((v for k, v in q if k == "reply"), "")
            shown = url if MODE == "vuln" else html.escape(url)
            self._send(200, '<html><head><meta name="generator" content="Moodle" /></head><body><p>Reply: %s</p>%s</body></html>' % (shown, FOOT))
        else:
            self._send(404, "<html><body>Not found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
