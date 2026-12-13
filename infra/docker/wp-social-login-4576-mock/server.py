#!/usr/bin/env python3
"""WordPress Social Login diagnostics page XSS mock (CVE-2014-4576).

WPSL4576_MODE:
  vuln     diagnostics.php prints xhrurl unencoded inside a single-quoted attribute
  patched  xhrurl is HTML-encoded
  echo     honeypot: prints every query value unencoded 
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("WPSL4576_MODE", "patched")
PAGE = "/wp-content/plugins/wordpress-social-login/services/diagnostics.php"
TITLE = "<html><head><title>Diagnostics</title></head><body><h1>WordPress Social Login diagnostics</h1>"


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
        if parts.path != PAGE:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        if MODE == "echo":
            self._send(200, TITLE + " ".join(params.values()) + "</body></html>")
            return
        val = params.get("xhrurl", "")
        if MODE != "vuln":
            val = html.escape(val)
        self._send(200, TITLE + "<script>var u = '%s';</script><a href='%s'>x</a></body></html>" % (val, val))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
