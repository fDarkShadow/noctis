#!/usr/bin/env python3
# Custom PC Builder Lite for WooCommerce: settings AJAX handler open (vuln) or absent (patched).
# CPCB_VARIANT=catchall: a server that answers every admin-ajax action with the same JSON error.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("CPCB_MODE", "patched") == "vuln"
CATCHALL = os.environ.get("CPCB_VARIANT", "") == "catchall"
README = "/wp-content/plugins/custom-pc-builder-lite-for-woocommerce/readme.txt"
ERROR = '{"err":1,"message":"Something went wrong"}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if urlsplit(self.path).path == README:
            self._send(200, "=== Custom PC Builder Lite for WooCommerce ===\nStable tag: trunk\n", "text/plain")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        action = parse_qs(body).get("action")
        if urlsplit(self.path).path != "/wp-admin/admin-ajax.php":
            self._send(404, "Not found")
        elif CATCHALL or (VULN and action == ["save_custom_pc_builder_lite"]):
            self._send(200, ERROR)
        else:
            # WordPress answers an action nobody handles with 400 and "0".
            self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
