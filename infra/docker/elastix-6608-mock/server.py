#!/usr/bin/env python3
"""Elastix MagpieRSS magpie_simple.php url parameter reflected XSS mock (CVE-2012-6608).

ELASTIX_MODE:
  vuln     <dir>/libs/magpierss/scripts/magpie_simple.php prints the raw url parameter
  patched  the url parameter is HTML-encoded
  echo     honeypot without the MagpieRSS markers: every path prints the raw query string
ELASTIX_DIR: install folder, default ""; other paths answer 404 (echo mode answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("ELASTIX_MODE", "patched")
DIR = os.environ.get("ELASTIX_DIR", "")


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
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % unquote(parts.query))
            return
        if parts.path != DIR + "/libs/magpierss/scripts/magpie_simple.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        url = parse_qs(parts.query).get("url", [""])[0]
        if MODE != "vuln":
            url = html.escape(url)
        self._send(200, "<html><body>Channel: <p>"
                        '<form>RSS URL: <input type="text" size="30" name="url" value="%s"><br />'
                        '<input type="submit" value="Parse RSS"></form></body></html>' % url)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
