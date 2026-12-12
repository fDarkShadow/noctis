#!/usr/bin/env python3
"""Contenido CMS front_content.php lang XSS mock (CVE-2014-9433).

CONTENIDO9433_MODE:
  vuln     /front_content.php?lang=<v> writes <v> unencoded into the page
  patched  the value is HTML-encoded
  echo     honeypot: every query value of every path is echoed unencoded (the witness must discard it)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("CONTENIDO9433_MODE", "patched")
HEAD = '<html><head><meta name="generator" content="CMS CONTENIDO 4.9.5" /></head>'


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
            self._send(200, HEAD + "<body>%s</body></html>" % " ".join(v for _, v in q))
        elif parts.path == "/front_content.php":
            lang = next((v for k, v in q if k == "lang"), "")
            shown = lang if MODE == "vuln" else html.escape(lang)
            self._send(200, HEAD + '<body><a href="front_content.php?idcat=1">Home</a><p>%s</p></body></html>' % shown)
        else:
            self._send(404, "<html><body>Not found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
