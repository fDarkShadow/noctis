#!/usr/bin/env python3
"""WPLP Cookie Consent settings route mock (CVE-2025-11754).

GDPR_MODE
  vuln        4.1.2: any token with platform=wordpress returns the settings
  patched     4.1.3: the token is compared with the stored one
  noroute     4.1.2 readme, REST API unavailable (version test only)
  noroutefix  4.1.3 readme, REST API unavailable
  other       another plugin refusing its own route
  catchall    every request answers the settings-like page
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("GDPR_MODE", "patched")
SETTINGS = ('{"site":{"url":"http://example.test","installed":1},"api":{"token":"MOCK-SECRET-TOKEN"},'
            '"account":{"email":"owner@example.test","id":"1","connected":true,"plan":"free","site_key":"k","product_id":""}}')


def forbidden(message):
    return '{"code":"rest_forbidden","message":"%s","data":{"status":401}}' % message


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
        path = urlsplit(self.path).path
        if MODE == "catchall":
            self._send(200, SETTINGS)
        elif path == "/wp-content/plugins/gdpr-cookie-consent/README.txt":
            version = "4.1.3" if MODE in ("patched", "noroutefix") else "4.1.2"
            title = "Another Plugin" if MODE == "other" else "Cookie Banner for GDPR / CCPA - WPLP Cookie Consent"
            self._send(200, "=== %s ===\nStable tag: %s\n" % (title, version), "text/plain")
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1"))
        if MODE == "catchall":
            self._send(200, SETTINGS)
        elif urlsplit(self.path).path != "/wp-json/gdpr/v1/settings" or MODE.startswith("noroute"):
            self._send(404, '{"code":"rest_no_route"}')
        elif MODE == "other":
            self._send(401, forbidden("Sorry, you are not allowed to do that."))
        elif form.get("platform", [""])[0] != "wordpress":
            self._send(401, forbidden("Invalid Authorization."))
        elif MODE == "vuln":
            self._send(200, SETTINGS)
        else:
            self._send(401, forbidden("Invalid authorization token."))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
