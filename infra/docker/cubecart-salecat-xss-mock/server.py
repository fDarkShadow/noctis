#!/usr/bin/env python3
"""CubeCart mock — /sale_cat.php/<path> reflected XSS (PATH_INFO written into the page).

CCSALE_MODE:
  vuln     reflects the decoded PATH_INFO of sale_cat.php raw
  patched  reflects it HTML-escaped
  always   echo server: reflects raw on every path, no CubeCart brand (must stay clean)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, unquote

from mocklib import serve

MODE = os.environ.get("CCSALE_MODE", "patched")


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

    def _reflect(self, s):
        return s if MODE in ("vuln", "always") else html.escape(s)

    def do_GET(self):
        u = urlsplit(self.path)
        brand = "" if MODE == "always" else "Powered by CubeCart"
        if u.path == "/index.php":
            self._send(200, "<html><body><h1>Store</h1><div>%s</div></body></html>" % brand)
        elif u.path.startswith("/sale_cat.php/") or MODE == "always":
            info = unquote(u.path.split("/sale_cat.php/", 1)[-1]) if "/sale_cat.php/" in u.path else unquote(u.path)
            self._send(200, '<html><body><a href="sale_cat.php/%s">x</a><div>%s</div></body></html>'
                       % (self._reflect(info), brand))
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
