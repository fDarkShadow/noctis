#!/usr/bin/env python3
"""Dokan Pro mock (CVE-2024-3922): assets, changelog.txt and the Moip webhook.

DOKAN_MODE: vuln (3.10.3, webhook sleeps), nomodule (3.10.3, Moip off), hidden (no versioned asset, webhook sleeps),
patched (3.11.0; its webhook sleeps too, so a probe sent to it would be reported), slow (every webhook reply takes
the same 5 s), flaky (no versioned asset, only the first delayed request is slow), other (not this product).
DOKAN_PREFIX: subdirectory WordPress is installed in; the front page stays at the web root.
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("DOKAN_MODE", "patched")
VERSION = "3.11.0" if MODE == "patched" else "3.10.3"
PREFIX = os.environ.get("DOKAN_PREFIX", "")
STALLED = []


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
        if MODE == "other":
            self._send(200, "<html><body>A shop without marketplace</body></html>")
        elif self.path == "/":
            tag = ""
            if MODE not in ("hidden", "slow", "flaky"):
                tag = f'<link rel="stylesheet" href="{PREFIX}/wp-content/plugins/dokan-pro/assets/css/dokan-pro.css?ver={VERSION}">'
            self._send(200, f"<html><head>{tag}</head><body>Marketplace</body></html>")
        elif self.path == PREFIX + "/wp-content/plugins/dokan-pro/changelog.txt":
            self._send(200, "### Changelog for the Dokan product\n", "text/plain")
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if self.path != PREFIX + "/wp-admin/admin.php?webhook=dokan-moip":
            self._send(404, "Not found", "text/plain")
            return
        m = re.search(r"sleep\((\d)\)", body)
        if MODE in ("vuln", "hidden", "patched") and m and "invoice.created" in body:
            time.sleep(int(m.group(1)))
        elif MODE == "flaky" and m and m.group(1) != "0" and not STALLED:
            STALLED.append(True)
            time.sleep(5)
        elif MODE == "slow":
            time.sleep(5)
        self.send_response(302)
        self.send_header("Location", "/wp-login.php")
        self.send_header("Content-Length", "0")
        self.end_headers()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
