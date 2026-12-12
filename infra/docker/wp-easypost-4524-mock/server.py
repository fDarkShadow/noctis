#!/usr/bin/env python3
"""WordPress Easy Post Types plugin media.php ref parameter XSS mock (CVE-2014-4524).

WPEP_MODE:
  vuln     <dir>/wp-content/plugins/easy-post-types/classes/custom-image/media.php prints ref raw in an inline script of the media chooser
  patched  ref is HTML-encoded
  echo     catch-all: every path prints the media chooser with ref raw
WPEP_DIR: WordPress folder, default "/wordpress"; other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("WPEP_MODE", "patched")
DIR = os.environ.get("WPEP_DIR", "/wordpress")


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
        i = parse_qs(parts.query).get("ref", [""])[0]
        if MODE == "echo" or parts.path == DIR + "/wp-content/plugins/easy-post-types/classes/custom-image/media.php":
            if MODE == "patched":
                i = html.escape(i)
            self._send(200, '<html><body><h2>Images Available</h2><script>var ref="%s";</script></body></html>' % i)
            return
        self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
