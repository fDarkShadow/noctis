#!/usr/bin/env python3
"""WordPress WP e-Commerce plugin cart_messages parameter XSS mock.

WPECOM_MODE:
  vuln     <WPECOM_DIR>/wp-content/plugins/wp-e-commerce/wpsc-theme/wpsc-cart_widget.php writes the decoded cart_messages[] values unencoded
  patched  the values are HTML-encoded
  echo     every .php path in the plugin directory writes cart_messages[] unencoded (control must suppress)
WPECOM_DIR: WordPress directory (default: web root)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("WPECOM_MODE", "patched")
BASE = os.environ.get("WPECOM_DIR", "").rstrip("/")
PLUGIN = BASE + "/wp-content/plugins/wp-e-commerce/"
PAGE = PLUGIN + "wpsc-theme/wpsc-cart_widget.php"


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
        msgs = parse_qs(u.query).get("cart_messages[]", [])
        if MODE == "patched":
            msgs = [html.escape(m) for m in msgs]
        if u.path == PAGE or (MODE == "echo" and u.path.startswith(PLUGIN) and u.path.endswith(".php")):
            self._send(200, "<html><body><div class=\"shoppingcart\">Your WP e-Commerce shopping cart</div>%s</body></html>" % "".join("<p class=\"cart_message\">%s</p>" % m for m in msgs))
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
