#!/usr/bin/env python3
"""PunBB forum index mock for the install.php version feed.

PUNBBX_VERSION (default 1.1.1): version printed in the footer of /punbb/index.php; "" hides it.
PUNBBX_MODE:
  vuln / patched  /punbb/index.php shows the footer "Powered by PunBB <version>" (the image sets the default version:
                  1.1.1 for vuln, 1.2.17 for patched; PUNBBX_VERSION overrides it)
  echo            catch-all: every path returns the same page with the footer
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("PUNBBX_MODE", "patched")
VERSION = os.environ.get("PUNBBX_VERSION", "1.1.1" if MODE == "vuln" else "1.2.17")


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

    @staticmethod
    def _page():
        v = (" " + VERSION) if VERSION else ""
        return ('<html><head><title>Forum Index</title></head><body><div id="punindex" class="pun">'
                '<p id="poweredby">Powered by <a href="http://www.punbb.org/">PunBB</a>%s</p></div></body></html>' % v)

    def do_GET(self):
        p = urlsplit(self.path).path
        if MODE == "echo" or p in ("/punbb/index.php",):
            return self._send(200, self._page())
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
