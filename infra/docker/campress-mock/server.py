#!/usr/bin/env python3
"""Campress theme: vuln 1.35 includes the layout file, patched 1.36, hardened 1.35 without inclusion, other theme, catchall."""
import os
import base64
from urllib.parse import parse_qs
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("CAMPRESS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != os.environ.get("CAMPRESS_BASE", "") + "/wp-content/themes/campress/style.css":
            return self._send(404, "Not found")
        name = "Twenty Ten" if MODE == "other" else "Campress"
        ver = "1.36" if MODE == "patched" else "1.35"
        self._send(200, "/*\nTheme Name: %s\nAuthor: ApusTheme\nVersion: %s\n*/\n" % (name, ver), "text/css")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        if self.path != os.environ.get("CAMPRESS_BASE", "") + "/wp-admin/admin-ajax.php" or \
                form.get("action") != ["campress_woocommerce_get_ajax_products"]:
            return self._send(400, "0")
        layout = form.get("layout", [""])[0]
        source = base64.b64encode(b"<?php\n/** WordPress Version */\n$wp_version = '6.5.2';\n$wp_db_version = 57155;\n").decode()
        if MODE == "catchall":
            return self._send(200, source, "text/html")
        if MODE in ("vuln", "other") and layout == "php://filter/convert.base64-encode/resource=../wp-includes/version":
            return self._send(200, '<div class="products">' + source + "</div>", "text/html")
        self._send(200, '<div class="products"></div>', "text/html")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
