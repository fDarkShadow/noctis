#!/usr/bin/env python3
"""CVE-2025-0864 (Active Products Tables) and CVE-2025-0930 (TeamCal Neo) reflected XSS.

LOT6349_MODE: vuln (unescaped echo) / patched (escaped echo, fixed release) / blind (affected release,
probe refused: only the version can tell) / echo (another product that echoes every query raw).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("LOT6349_MODE", "patched")
PATCHED = MODE == "patched"
README = "/wp-content/plugins/profit-products-tables-for-woocommerce/readme.txt"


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
        url = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(url.query).items()}
        if MODE == "echo":
            return self._send(200, "<html><body>You asked for " + unquote(self.path) + "</body></html>")
        if url.path == README:
            tag = "1.1.1" if PATCHED else "1.0.6.4"
            return self._send(200, "=== Active Products Tables for WooCommerce ===\nStable tag: %s\n\n== Changelog ==\n\n= %s =\n" % (tag, tag), "text/plain")
        if url.path == "/wp-admin/admin-ajax.php" and q.get("action") == "woot_get_smth":
            if MODE == "blind":
                return self._send(403, "Forbidden")
            value = q.get("shortcodes_set", "")
            if PATCHED:
                value = html.escape(value)
            return self._send(200, '<div class="woot-content-in-popup"><p>' + value + "</div>")
        if url.path == "/teamcal/src/index.php":
            version = "6.3.1" if PATCHED else "3.8.2"
            head = "<!DOCTYPE html>\n<html>\n<head>\n  <!--\n      Application: TeamCal Neo %s\n  -->\n</head>\n<body>\n" % version
            if q.get("action") != "calendarview":
                return self._send(200, head + "Home</body></html>")
            if MODE == "blind":
                return self._send(200, head + "You are not allowed to view this page.</body></html>")
            value = q.get("abs", "all")
            if PATCHED:
                value = html.escape(value)
            link = '<a href="index.php?action=calendarview&amp;group=999999&amp;abs=%s">next</a>' % value
            return self._send(200, head + link + "</body></html>")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)  # HTTP:80 + HTTPS:443 (cert from the base image)
