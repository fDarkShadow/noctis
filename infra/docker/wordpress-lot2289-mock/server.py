#!/usr/bin/env python3
"""WordPress theme stylesheets and plugin readmes. MOCK_MODE: <vuln|patched|other>-<product>"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE, _, PRODUCT = os.environ.get("MOCK_MODE", "patched-arlo").partition("-")

# kind, slug, name, vulnerable version, fixed (or next) version
PRODUCTS = {
    "modalsurvey": ("plugin", "modal-survey", "Modal Survey", "2.0.2.0.1", "2.0.2.0.2"),
    "ivyschool": ("theme", "ivy-school", "Ivy School", "1.6.0", "1.6.1"),
    "seofycore": ("plugin", "seofy-core", "Seofy Core", "1.6.8", "1.6.11"),
    "arlo": ("theme", "arlo", "Arlo", "6.0.3", "6.0.4"),
    "whmpress": ("plugin", "whmpress", "WHMpress", "6.2-revision-9", "6.2-revision-10"),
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
        kind, slug, name, old, new = PRODUCTS[PRODUCT]
        leaf = "style.css" if kind == "theme" else "readme.txt"
        if self.path.split("?", 1)[0] != "/wp-content/%ss/%s/%s" % (kind, slug, leaf):
            return self._send(404, "Not found")
        if MODE == "other":
            # Same directory, another product.
            name = "Another Shop Kit"
        version = new if MODE == "patched" else old
        if kind == "theme":
            self._send(200, "/*\nTheme Name: %s\nVersion: %s\n*/\n" % (name, version), "text/css")
        else:
            self._send(200, "=== %s ===\nStable tag: %s\n\n== Description ==\n%s\n" % (name, version, name))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
