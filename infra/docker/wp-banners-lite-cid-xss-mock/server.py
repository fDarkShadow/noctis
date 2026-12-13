#!/usr/bin/env python3
"""WordPress WP Banners Lite plugin cid parameter XSS mock.

WPBLITE_MODE:
  vuln     <WPBLITE_DIR>/wp-content/plugins/wp-banners-lite/wpbanners_show.php writes the decoded cid value unencoded
  patched  the values are HTML-encoded
  echo     every .php path in the plugin directory writes cid unencoded (control must suppress)
WPBLITE_DIR: WordPress directory (default: web root)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("WPBLITE_MODE", "patched")
BASE = os.environ.get("WPBLITE_DIR", "").rstrip("/")
PLUGIN = BASE + "/wp-content/plugins/wp-banners-lite/"
PAGE = PLUGIN + "wpbanners_show.php"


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
        msgs = parse_qs(u.query).get("cid", [])
        if MODE == "patched":
            msgs = [html.escape(m) for m in msgs]
        if u.path == PAGE or (MODE == "echo" and u.path.startswith(PLUGIN) and u.path.endswith(".php")):
            self._send(200, "<html><body><div class=\"wpbanner\">Banner</div>%s</body></html>" % "".join("<div class=\"wpbanner-error\">Invalid campaign %s</div>" % m for m in msgs))
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
