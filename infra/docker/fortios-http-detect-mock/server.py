#!/usr/bin/env python3
"""FortiOS image-fingerprint detection mock (no CVE) — negative cases only.

The Fortinet images are not redistributable, so no mode serves a FortiOS image;
the match path is checked with a scratch copy of the feed (see the feed header).

FORTI_MODE
  patched  none of the image paths exists (404)
  decoy    every image path serves a GIF that is not a Fortinet image
  html     every path answers 200 text/html (soft-404 site)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("FORTI_MODE", "patched")
IMAGE_PATHS = {
    "/favicon.ico", "/images/logon_merge.gif", "/favicon/favicon-16x16.png",
    "/resource/images/logon_t.gif", "/resource/images/logon.gif",
    "/customviews/image/login_bg/", "/images/login_top.gif",
    "/theme1/images/logo.gif", "/images/logo.gif",
}
DECOY = b"GIF89a\x01\x00\x01\x00\x80\x00\x00\xff\xff\xff\x00\x00\x00!\xf9\x04\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;noctis-decoy"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "html":
            return self._send(200, "<html><body>Welcome</body></html>")
        if MODE == "decoy" and path in IMAGE_PATHS:
            return self._send(200, DECOY, "image/gif")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
