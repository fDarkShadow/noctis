#!/usr/bin/env python3
"""Saurus CMS profile_data.php data_search XSS mock (CVE-2015-1562).

SAURUS1562_MODE:
  vuln     <dir>/admin/ names Saurus CMS; <dir>/admin/profile_data.php prints data_search unencoded
  patched  data_search is HTML-encoded
  echo     honeypot: every path prints every query value unencoded, with a Saurus CMS mention
SAURUS1562_DIR: install folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("SAURUS1562_MODE", "patched")
DIR = os.environ.get("SAURUS1562_DIR", "").rstrip("/")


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
            self._send(200, "<html><body><h1>Saurus CMS</h1>%s</body></html>" % " ".join(params.values()))
            return
        if parts.path == DIR + "/admin/":
            self._send(200, "<html><head><title>Saurus CMS admin</title></head><body><h1>Saurus CMS</h1></body></html>")
            return
        if parts.path != DIR + "/admin/profile_data.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        value = params.get("data_search", "")
        if MODE != "vuln":
            value = html.escape(value)
        self._send(200, "<html><body><h1>Saurus CMS</h1><form><input name=\"data_search\" value=\"%s\"></form></body></html>" % value)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
