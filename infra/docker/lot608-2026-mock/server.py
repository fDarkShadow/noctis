#!/usr/bin/env python3
"""Lot 608 mocks. LOT608_PRODUCT: synway or career. LOT608_VARIANT: other (another product),
catchall (synway: same form on every path), login (synway: login page), prefix (career under /wordpress)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("LOT608_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT608_PRODUCT", "")
VARIANT = os.environ.get("LOT608_VARIANT", "")

FORM = ('<html><body><form method="post"><input type="checkbox" name="enable_radius">'
        '<input type="text" name="radius_address"><input type="password" name="shared_secret">'
        '<input type="text" name="radius_address2"><input type="submit" name="save"></form></body></html>')
LOGIN = '<html><body><form method="post"><input name="username"><input type="password" name="password"></form></body></html>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if PRODUCT == "synway":
            if VARIANT == "catchall":
                return self._send(200, FORM)
            if path == "/en/9-2radius.php" and VARIANT != "other":
                return self._send(200, FORM if VULN and VARIANT != "login" else LOGIN)
        if PRODUCT == "career":
            prefix = "/wordpress" if VARIANT == "prefix" else ""
            if path == prefix + "/wp-content/plugins/career-section/readme.txt":
                name = "Other Plugin" if VARIANT == "other" else "Career Section"
                return self._send(200, "=== %s ===\nStable tag: %s\n" % (name, "1.6" if VULN else "1.7"), "text/plain")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
