#!/usr/bin/env python3
"""WordPress mock for CVE-2025-3662 (FancyBox for WordPress) and CVE-2025-4054 (Relevanssi).

WP_MODE: vuln | patched
PRODUCT: fancybox | relevanssi | relevanssi-premium | other
PREFIX:  WordPress base path, default "" (web root)
VIEW:    all (readme and home page) | home (no readme) | drop-premium (the Premium readme
         request gets no reply)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

VULN = os.environ.get("WP_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("PRODUCT", "other")
PREFIX = os.environ.get("PREFIX", "").rstrip("/")
VIEW = os.environ.get("VIEW", "all")

PLUGINS = {
    "fancybox": ("fancybox-for-wordpress", "FancyBox for WordPress", "3.3.5", "3.3.6"),
    "relevanssi": ("relevanssi", "Relevanssi - A Better Search", "4.24.3", "4.24.4"),
    "relevanssi-premium": ("relevanssi-premium", "Relevanssi Premium", "2.27.4", "2.27.5"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if VIEW == "drop-premium" and "/relevanssi-premium/" in path:
            self.close_connection = True
            return
        plugin = PLUGINS.get(PRODUCT)
        if plugin:
            slug, title, old, new = plugin
            version = old if VULN else new
            if VIEW != "home" and path == f"{PREFIX}/wp-content/plugins/{slug}/readme.txt":
                return self._send(200, f"=== {title} ===\nContributors: someone\nStable tag: {version}\n\nText.\n")
        if path == PREFIX + "/":
            head = f"<!-- Fancybox for WordPress v{version} -->" if PRODUCT == "fancybox" else ""
            return self._send(200, f"<html><head>{head}</head><body>A WordPress site</body></html>", "text/html")
        self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
