#!/usr/bin/env python3
"""WordPress Slideshow plugin randomId XSS mock.

SLIDESHOW_MODE:
  vuln     <SLIDESHOW_DIR>/wp-content/plugins/slideshow-jquery-image-gallery/views/SlideshowPlugin/slideshow.php
           writes the decoded randomId unencoded
  patched  randomId is HTML-encoded
  echo     every .php path in the view directory writes it unencoded (control must suppress)
SLIDESHOW_DIR: WordPress directory (default: web root)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("SLIDESHOW_MODE", "patched")
BASE = os.environ.get("SLIDESHOW_DIR", "").rstrip("/")
VIEWS = BASE + "/wp-content/plugins/slideshow-jquery-image-gallery/views/SlideshowPlugin/"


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
        u = urlsplit(self.path)
        rid = parse_qs(u.query).get("randomId", [""])[0]
        if MODE == "patched":
            rid = html.escape(rid)
        if u.path == VIEWS + "slideshow.php" or (MODE == "echo" and u.path.startswith(VIEWS) and u.path.endswith(".php")):
            self._send(200, "<div class=\"slideshow_container\" id=\"slideshow_%s\"></div>" % rid)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
