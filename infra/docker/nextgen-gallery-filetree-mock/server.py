#!/usr/bin/env python3
"""NextGEN Gallery mock — POST /wordpress/wp-content/plugins/nextgen-gallery/.../jqueryFileTree.php (dir=<path>).

NG_MODE:
  vuln     dir=/etc/ lists a directory naming /etc/init.d, other directories an empty list
  patched  the connector only lists below the gallery folder (empty list for any dir)
  always   any request returns the /etc listing (echo/honeypot, must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("NG_MODE", "patched")
PATH = "/wordpress/wp-content/plugins/nextgen-gallery/products/photocrati_nextgen/modules/nextgen_addgallery_page/static/jquery.filetree/connectors/jqueryFileTree.php"
LISTING = '<ul class="jqueryFileTree"><li class="directory collapsed"><a href="#" rel="/etc/init.d/">init.d</a></li><li class="directory collapsed"><a href="#" rel="/etc/init/">init</a></li></ul>'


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

    def do_POST(self):
        if urlsplit(self.path).path != PATH:
            return self._send(404, "Not found")
        n = int(self.headers.get("Content-Length", "0") or 0)
        d = parse_qs(self.rfile.read(n).decode()).get("dir", [""])[0]
        if MODE == "always" or (MODE == "vuln" and d == "/etc/"):
            return self._send(200, LISTING)
        self._send(200, '<ul class="jqueryFileTree" style="display: none;"></ul>')

    def do_GET(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
