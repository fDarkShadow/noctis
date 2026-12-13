#!/usr/bin/env python3
"""Simple Invoices mock — invoice manager having parameter XSS (CVE-2012-4932).

SI4932_MODE:
  vuln     index.php prints the having parameter unencoded
  patched  having is HTML-encoded
  echo     honeypot: every path prints every query value unencoded (no application menu)
SI4932_DIR: install directory, default "/simpleinvoices"; other paths answer 404.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("SI4932_MODE", "patched")
BASE = os.environ.get("SI4932_DIR", "/simpleinvoices").rstrip("/")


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
        if parts.path != BASE + "/index.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        having = params.get("having", "")
        if MODE != "vuln":
            having = html.escape(having)
        self._send(200, "<html><head><title>Simple Invoices</title></head><body>"
                        '<ul><li><a href="index.php">Dashboard</a></li>'
                        '<li><a href="index.php?module=system_defaults&amp;view=manage">Settings</a></li></ul>'
                        '<span>>Simple Invoices</span>'
                        "<p>Having filter: %s</p></body></html>" % having)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
