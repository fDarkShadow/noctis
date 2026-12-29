#!/usr/bin/env python3
"""WordPress mock for the Optimize More! - Images settings export and the Peach Payments AJAX action.

LOT_VARIANT=subdir serves WordPress under /blog. LOT_VARIANT=catchall answers every request like the vulnerable
endpoint, as a honeypot would: it must not be reported.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT_VARIANT", "")
BASE = "/blog" if VARIANT == "subdir" else ""
SETTINGS = b'{"enable_lazyload":false,"enable_lazyload_images":false,"img_cdn_url":""}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=None):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _export(self):
        self._send(200, SETTINGS, "application/json",
                   {"Content-Disposition": "attachment; filename=opm-img_Site_settings.json"})

    def do_GET(self):
        url = urlsplit(self.path)
        action = parse_qs(url.query).get("opm_img-action", [""])[0]
        if VARIANT == "catchall" and action:
            self._export()
        elif url.path == BASE + "/" and VULN and action == "export":
            self._export()
        elif url.path == BASE + "/":
            self._send(200, b"<html><head><title>Site</title></head><body>Home</body></html>")
        else:
            self._send(404, b"Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode(errors="replace")
        action = parse_qs(body).get("action", [""])[0]
        if VARIANT == "catchall":
            self._send(200, b"")
        elif urlsplit(self.path).path != BASE + "/wp-admin/admin-ajax.php":
            self._send(404, b"Not found")
        elif VULN and action == "peachCardUpdateOrder":
            self._send(200, b"")
        else:
            self._send(400, b"0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
