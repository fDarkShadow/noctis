#!/usr/bin/env python3
"""WordPress NextGen Smooth Gallery galleryID XSS mock.

NSG_MODE:
  vuln     <NSG_DIR>/wp-content/plugins/nextgen-smooth-gallery/nggSmoothFrame.php writes the decoded galleryID unencoded
  patched  galleryID is HTML-encoded
  echo     every .php path in the plugin directory writes it unencoded (control must suppress)
  nomarker like vuln but the frame lacks the gallery markers
NSG_DIR: WordPress directory (default: web root)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("NSG_MODE", "patched")
BASE = os.environ.get("NSG_DIR", "").rstrip("/")
PLUGIN = BASE + "/wp-content/plugins/nextgen-smooth-gallery/"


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
        gid = parse_qs(u.query).get("galleryID", [""])[0]
        if MODE == "patched":
            gid = html.escape(gid)
        if u.path == PLUGIN + "nggSmoothFrame.php" or (MODE == "echo" and u.path.startswith(PLUGIN) and u.path.endswith(".php")):
            if MODE == "nomarker":
                body = "<html><body><div id=\"g%s\"></div></body></html>" % gid
            else:
                body = ("<html><head><script>window.addEvent('domready', function(){ var myGallery_%s = 1; });</script>"
                        "</head><body><div id=\"myGallery_%s\"></div></body></html>" % (gid, gid))
            self._send(200, body)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
