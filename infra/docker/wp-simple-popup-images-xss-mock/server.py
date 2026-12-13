#!/usr/bin/env python3
"""WordPress simple-popup-images plugin z parameter XSS mock.

SPI_MODE:
  vuln     <SPI_DIR>/wp-content/plugins/simple-popup-images/popup.php writes the decoded z value unencoded
  patched  the values are HTML-encoded
  echo     every .php path in the plugin directory writes z unencoded (control must suppress)
SPI_DIR: WordPress directory (default: web root)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("SPI_MODE", "patched")
BASE = os.environ.get("SPI_DIR", "").rstrip("/")
PLUGIN = BASE + "/wp-content/plugins/simple-popup-images/"
PAGE = PLUGIN + "popup.php"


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
        msgs = parse_qs(u.query).get("z", [])
        if MODE == "patched":
            msgs = [html.escape(m) for m in msgs]
        if u.path == PAGE or (MODE == "echo" and u.path.startswith(PLUGIN) and u.path.endswith(".php")):
            self._send(200, "<html><body>%s</body></html>" % "".join("<img src=\"%s\" width=\"\" height=\"\" border=\"0\" alt=\"\"/>" % m for m in msgs))
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
