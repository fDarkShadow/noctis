#!/usr/bin/env python3
"""pragmaMX img_popup.php img_url reflected XSS mock (CVE-2012-2452).

PRAGMAMX_MODE:
  vuln     the SPAW img_popup.php prints the raw img_url inside the page
  patched  img_url is HTML-encoded
  echo     honeypot without the pragmaMX marker: every path prints the raw query string
PRAGMAMX_DIR: install folder, default "/pragmamx"; other paths answer 404 (echo mode answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("PRAGMAMX_MODE", "patched")
DIR = os.environ.get("PRAGMAMX_DIR", "/pragmamx")
POPUP = "/includes/wysiwyg/spaw/editor/plugins/imgpopup/img_popup.php"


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
        if parts.path == DIR + "/index.php":
            self._send(200, "<html><head><title>site</title></head><body>"
                            "<a href=\"index.php\">Powered by >pragmaMx</a></body></html>")
        elif parts.path == DIR + POPUP:
            img = parse_qs(parts.query, keep_blank_values=True).get("img_url", [""])[0]
            if MODE != "vuln":
                img = html.escape(img)
            self._send(200, "<html><body><img src=\"%s\"></body></html>" % img)
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
