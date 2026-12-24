#!/usr/bin/env python3
"""Helloprint WordPress plugin mock (CVE-2025-26534).

HELLOPRINT_MODE  vuln (2.0.7, anonymous remove_product_file) or patched (2.0.8)
HP_AJAX          "none" registers no file removal action; "refuse_all" answers 403 -1 to every action;
                 "blocked" forbids admin-ajax.php with an HTML page
HP_PREFIX        directory WordPress lives under (default "")
HP_TITLE         readme title, to stand for another product
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

VULN = os.environ.get("HELLOPRINT_MODE", "patched") == "vuln"
AJAX = os.environ.get("HP_AJAX", "")
PREFIX = os.environ.get("HP_PREFIX", "")
TITLE = os.environ.get("HP_TITLE", "Plug your WooCommerce into the largest catalog of customized print products from Helloprint")
# The real 2.0.8 package still announces 2.0.7.
VERSION = "2.0.7"
README = f"=== {TITLE} ===\nContributors: HelloPrint\nStable tag: {VERSION}\n"
ACTION = "remove_product_file" if VULN else "remove_wphp_product_file"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == PREFIX + "/wp-content/plugins/helloprint/README.txt":
            self._send(200, README)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        path = self.path.split("?", 1)[0]
        # admin-ajax.php sits under the directory WordPress is installed in.
        if path != PREFIX + "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        action = parse_qs(body).get("action", [""])[0]
        if AJAX == "blocked":
            return self._send(403, "<html>Forbidden</html>", "text/html")
        if AJAX == "refuse_all" or (AJAX != "none" and action == ACTION):
            return self._send(403, "-1")
        self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
