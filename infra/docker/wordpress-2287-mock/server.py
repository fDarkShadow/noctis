#!/usr/bin/env python3
"""WordPress Uploader notify.php blog reflected XSS mock (CVE-2013-2287).

UPL2287_MODE:
  vuln     views/notify.php prints the blog parameter raw
  patched  the value is HTML-encoded
  echo     honeypot without the plugin: every path prints its decoded query string raw
UPL2287_DIR: WordPress folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("UPL2287_MODE", "patched")
DIR = os.environ.get("UPL2287_DIR", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % unquote(parts.query))
        elif parts.path == DIR + "/wp-content/plugins/uploader/views/notify.php":
            q = parse_qs(parts.query)
            blog = q.get("blog", [""])[0]
            if MODE != "vuln":
                blog = html.escape(blog)
            self._send(200, "<html><body><p>NaN file uploaded</p><p>Blog: %s</p></body></html>" % blog)
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
