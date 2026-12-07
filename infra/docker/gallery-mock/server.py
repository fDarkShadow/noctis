#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("GALLERY_MODE", "patched") == "vuln"
# GALLERY_VERSION overrides the footer version (boundary hosts: 1.6-RC2 / 1.6-RC3).
VERSION = os.environ.get("GALLERY_VERSION") or ("1.5.9" if VULN_MODE else "1.5.10")
# GALLERY_LAYOUT=other: a Gallery 2 style footer that must never match.
LAYOUT = os.environ.get("GALLERY_LAYOUT", "gallery1")

PAGE1 = (
    "<html><head><title>Gallery</title></head><body>\n"
    "<span class=\"fineprint\">Powered by <a href=\"http://gallery.sourceforge.net\">"
    "<span class=\"g-logo\">Gallery</span></a> v%s</span>\n</body></html>"
)
PAGE_OTHER = (
    "<html><body><div id=\"g-footer\">Powered by <a href=\"http://gallery.menalto.com\">"
    "Gallery 3.0.1</a> v1.2.3 decoy</div></body></html>"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.split("?")[0] in ("/gallery/index.php", "/gallery/"):
            self._send(200, PAGE1 % VERSION if LAYOUT == "gallery1" else PAGE_OTHER)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
