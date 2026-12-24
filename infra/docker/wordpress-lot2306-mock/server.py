#!/usr/bin/env python3
"""WordPress theme stylesheets and plugin readmes. MOCK_MODE: <vuln|patched|other>-<product>"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE, _, PRODUCT = os.environ.get("MOCK_MODE", "patched-katerio").partition("-")

# kind, slug, name, vulnerable version, fixed (or next) version
PRODUCTS = {
    "nws": ("plugin", "national-weather-service-alerts", "National Weather Service Alerts", "1.3.5", "1.3.6"),
    "katerio": ("theme", "katerio", "Katerio", "1.5.1", "1.5.2"),
    "davenport": ("theme", "davenport", "Davenport", "1.3", "1.4"),
    "domnoo": ("theme", "domnoo", "Domnoo", "1.49", "1.52.1"),
    "brw": ("plugin", "ova-brw", "BRW", "1.8.7", "1.8.8"),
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
            # The real National Weather Service Alerts readme is titled with the "Plugin Name" placeholder.
            title = "Plugin Name" if slug.startswith("national-") else name
            self._send(200, "=== %s ===\nStable tag: %s\n\n== Description ==\nThe %s plugin.\n" % (title, version, name))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
