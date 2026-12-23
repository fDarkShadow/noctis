#!/usr/bin/env python3
"""MIPL Checkout Fields for WooCommerce mock (CVE-2026-8778).

MIPL_MODE: vuln (1.2.1, any file type is moved), patched (1.2.5, route needs a permission),
norest (1.2.1 with the REST route unreachable), other (no such plugin).
Nothing is ever stored.
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("MIPL_MODE", "patched")
VERSION = "1.2.5" if MODE == "patched" else "1.2.1"
README = ("=== MIPL Grouped Checkout Fields for WooCommerce \u2013 Customize & Organize Checkout Fields. ===\n"
          "Contributors: mulika\nStable tag: %s\n" % VERSION)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE != "other" and self.path == "/wp-content/plugins/mipl-wc-checkout-fields/readme.txt":
            return self._send(200, README, "text/plain; charset=utf-8")
        self._send(404, "Not found", "text/plain")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        url = urlsplit(self.path)
        route = parse_qs(url.query).get("rest_route", [""])[0]
        if MODE in ("other", "norest") or route != "/mipl-wc-cf/v1/upload_file_data":
            return self._send(404, json.dumps({"code": "rest_no_route"}))
        if MODE == "patched":
            return self._send(401, json.dumps({"code": "rest_forbidden"}))
        if b'name="mipl_wc_file"; filename="' not in raw:
            return self._send(200, '{"status":"error","message":"Invalid request!"}')
        name = raw.split(b'filename="', 1)[1].split(b'"', 1)[0]
        # No file system accepts a name this long: the move fails.
        if len(name) > 255:
            return self._send(200, '{"status":"error","message":"File uploading error"}')
        self._send(200, '{"status":"success","message":"","file_url":""}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
