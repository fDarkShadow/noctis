#!/usr/bin/env python3
"""WordPress plugin mock for the readme and REST checks of CVE-2024-50496/50498/50510/50523/50525.

WPL_PRODUCT  plugin slug served
WPL_VERSION  readme "Stable tag"
WPL_TITLE    readme title (to stand for another product)
WPL_PREFIX   directory WordPress lives under (default "")
WPL_EVAL     wp-query-console only: "1" evaluates print() of a product like the plugin, "echo" echoes the request body,
             "0" has no route
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

VULN = os.environ.get("WPL_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("WPL_PRODUCT", "wp-query-console")
DEFAULTS = {
    "ar-for-wordpress": ("AR For WordPress", "6.2", "7.0"),
    "ar-for-woocommerce": ("AR For Woocommerce", "6.2", "7.0"),
    "allpost-contactform": ("All Post Contact Form", "1.8.2", "1.8.3"),
    "helloprint": ("Plug your WooCommerce into the largest catalog of customized print products from Helloprint", "2.0.4", "2.0.5"),
    "wp-query-console": ("WP Query Console", "1.0", "1.1"),
}
TITLE = os.environ.get("WPL_TITLE", DEFAULTS[PRODUCT][0])
VERSION = os.environ.get("WPL_VERSION", DEFAULTS[PRODUCT][1 if VULN else 2])
PREFIX = os.environ.get("WPL_PREFIX", "")
EVAL = os.environ.get("WPL_EVAL", "1" if VULN else "0")
README = f"=== {TITLE} ===\nContributors: acme\nStable tag: {VERSION}\n"
NAME = "README.txt" if PRODUCT in ("helloprint", "wp-query-console") else "readme.txt"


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
        if self.path == f"{PREFIX}/wp-content/plugins/{PRODUCT}/{NAME}":
            self._send(200, README)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        if PRODUCT != "wp-query-console" or self.path != PREFIX + "/?rest_route=/wqc/v1/query" or EVAL == "0":
            return self._send(404, '{"code":"rest_no_route"}', "application/json")
        if EVAL == "echo":
            return self._send(200, body)
        args = parse_qs(body).get("queryArgs", [""])[0]
        m = re.fullmatch(r"print\('NOCTIS'\.\((\d+)\*(\d+)\)\.'END'\)", args)
        out = f"NOCTIS{int(m[1]) * int(m[2])}END" if m else ""
        self._send(400, out + '{"status":"error","data":"null","message":"Query args invalid"}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
