#!/usr/bin/env python3
"""WordPress Paid Memberships Pro 2Checkout handler mock (CVE-2024-37277).

PMPRO_MODE
  vuln        3.0.4: a request signed with an empty secret word redirects to the confirmation page
  patched     3.0.5: every notification ends with an empty 200
  redirectall a site redirecting every request to a URL holding pmpro_level
PMPRO_PREFIX    sub-directory of the WordPress install
PMPRO_README    Stable tag served by the plugin readme (empty: no readme)
"""
import hashlib
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("PMPRO_MODE", "patched")
PREFIX = os.environ.get("PMPRO_PREFIX", "")
README = os.environ.get("PMPRO_README", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", headers=()):
        body = body.encode()
        self.send_response(code)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _confirm(self):
        self._send(302, "", [("Location", PREFIX + "/membership-confirmation/?pmpro_level")])

    def do_GET(self):
        if MODE == "redirectall":
            return self._confirm()
        url = urlsplit(self.path)
        if README and url.path == PREFIX + "/wp-content/plugins/paid-memberships-pro/readme.txt":
            return self._send(200, "=== Paid Memberships Pro ===\nContributors: strangerstudios\nStable tag: %s\n" % README)
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        if url.path == PREFIX + "/wp-admin/admin-ajax.php" and query.get("action") == "twocheckout-ins":
            signed = "".join(query.get(k, "") for k in ("sid", "order_number", "total"))
            if MODE == "vuln" and query.get("key") == hashlib.md5(signed.encode()).hexdigest().upper():
                return self._confirm()
            return self._send(200)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
