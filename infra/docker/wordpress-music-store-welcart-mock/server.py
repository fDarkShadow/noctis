#!/usr/bin/env python3
"""WordPress mock for Music Store (CVE-2026-82304) and Welcart e-Commerce (CVE-2026-19887).

WPL162_MODE: vuln (music-store 1.4.4, usc-e-shop 2.12.1) or patched (1.4.5 answers 403, 2.12.2).
WPL162_VARIANT: filtered (the SQL probe is blocked, only the readme is left) or other (another
WordPress site that echoes the request and has neither plugin).
WPL162_PREFIX: serve WordPress under a subdirectory.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("WPL162_MODE", "patched") == "vuln"
VARIANT = os.environ.get("WPL162_VARIANT", "")
PREFIX = os.environ.get("WPL162_PREFIX", "")
UNION = re.compile(r'^"\) UNION SELECT (\d+)\*(\d+),(\d+)\*(\d+)-- -$')
READMES = {
    "music-store": ("Music Store - WordPress eCommerce", "1.4.4" if VULN else "1.4.5"),
    "usc-e-shop": ("Welcart e-Commerce", "2.12.1" if VULN else "2.12.2"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ctype="text/plain; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if VARIANT == "other":
            return self._send(200, f"<html>You asked for {self.path}</html>", "text/html")
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        for slug, (title, version) in READMES.items():
            if path == f"/wp-content/plugins/{slug}/readme.txt":
                return self._send(200, f"=== {title} ===\nRequires at least: 5.6\nStable tag: {version}\n")
        query = parse_qs(url.query)
        if path == "/wp-admin/admin-ajax.php" and query.get("ms-action") == ["paypal-data"]:
            if VARIANT == "filtered" or not VULN:
                return self._send(403, '{"success":false,"data":{"message":"Insufficient permissions."}}')
            match = UNION.match(query.get("from", [""])[0])
            if match:
                a, b, c, d = map(int, match.groups())
                return self._send(200, '[{"mc_currency":null,"sum":null},'
                                       f'{{"mc_currency":"{a * b}","sum":"{c * d}"}}]')
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
