#!/usr/bin/env python3
"""Mock of a WordPress site using Membership For WooCommerce (CVE-2025-49265). admin-ajax.php answers
like WordPress: 403 "-1" when the handler runs and fails its nonce check, 400 "0" for an action with
no handler. Modes: vuln (2.8.1, whose README says 2.8.2), patched (2.8.2), subdir (under /blog),
old (2.1.2, without the handler), catchall (403 -1 to every action), other (no such plugin)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("MS49265_MODE", "patched")
PREFIX = "/blog" if MODE == "subdir" else ""
VERSION = "2.1.2" if MODE == "old" else "2.8.2"
README = "=== Membership For WooCommerce ===\nStable tag: " + VERSION + "\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE != "other" and path == PREFIX + "/wp-content/plugins/membership-for-woocommerce/README.txt":
            self._send(200, README)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode(errors="replace"))
        if urlsplit(self.path).path != PREFIX + "/wp-admin/admin-ajax.php":
            self._send(404, "Not found")
        elif MODE == "catchall" or (MODE in ("vuln", "subdir")
                                    and form.get("action") == ["wps_membership_cancel_membership_count"]):
            self._send(403, "-1")
        else:
            self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
