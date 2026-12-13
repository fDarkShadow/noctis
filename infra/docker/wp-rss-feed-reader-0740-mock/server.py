#!/usr/bin/env python3
"""WordPress RSS Feed Reader plugin magpie_slashbox.php rss_url XSS mock (CVE-2011-0740).

WPRSS_MODE:
  vuln     <dir>/wp-content/plugins/rss-feed-reader/magpie/scripts/magpie_slashbox.php prints rss_url raw
  patched  rss_url is HTML-encoded
  echo     honeypot: every path prints the raw query string
WPRSS_DIR: WordPress folder, default ""; other paths answer 404 (echo mode answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("WPRSS_MODE", "patched")
DIR = os.environ.get("WPRSS_DIR", "").rstrip("/")
SCRIPT = DIR + "/wp-content/plugins/rss-feed-reader/magpie/scripts/magpie_slashbox.php"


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
        if parts.path != SCRIPT:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        url = parse_qs(parts.query, keep_blank_values=True).get("rss_url", [""])[0]
        if MODE != "vuln":
            url = html.escape(url)
        self._send(200, "<html><body><b>Slashbox</b> for <i>%s</i></body></html>" % url)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
