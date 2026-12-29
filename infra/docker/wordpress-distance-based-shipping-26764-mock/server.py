#!/usr/bin/env python3
"""Distance Based Shipping Calculator connection status route (CVE-2025-26764).

DBSC_MODE=vuln     release 2.0.22: POST ?rest_route=/fdo-company-id/update-status answers true without credentials
DBSC_MODE=patched  release 2.0.23: the route answers 401
DBSC_VERSION       overrides the announced release
DBSC_ROUTE         "open" / "refused" overrides the route answer (another plugin can register the same route)
DBSC_INACTIVE=1    the files are present but the home page does not load the plugin's script
DBSC_PREFIX        directory the site lives under (e.g. /blog)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("DBSC_MODE", "patched") == "vuln"
VERSION = os.environ.get("DBSC_VERSION") or ("2.0.22" if VULN else "2.0.23")
OPEN = os.environ.get("DBSC_ROUTE", "open" if VULN else "refused") == "open"
ACTIVE = os.environ.get("DBSC_INACTIVE") != "1"
PREFIX = os.environ.get("DBSC_PREFIX", "")
SLUG = "/wp-content/plugins/distance-based-shipping-calculator"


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
        if url.path == PREFIX + SLUG + "/readme.txt":
            return self._send(200, f"=== Distance Based Shipping Calculator ===\nStable tag: {VERSION}\n\n== Changelog ==\n\n= {VERSION} =\n* Maintenance.\n", "text/plain")
        if url.path == PREFIX + "/":
            script = f'<script src="{PREFIX}{SLUG}//admin/assets/en-distance-base-shipping-admin-frontend.js?ver=1.0.2"></script>' if ACTIVE else ""
            return self._send(200, f"<html><title>Shop</title>{script}</html>")
        return self._send(404, "Not found")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        url = urlsplit(self.path)
        if url.path == PREFIX + "/" and parse_qs(url.query).get("rest_route") == ["/fdo-company-id/update-status"]:
            if OPEN:
                return self._send(200, "true", "application/json; charset=UTF-8")
            return self._send(401, '{"code":"rest_authentication_error","data":{"status":401}}', "application/json")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
