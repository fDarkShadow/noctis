#!/usr/bin/env python3
"""Support Ticket System for WooCommerce readme (CVE-2025-60235).
STSW_MODE: vuln (2.0.7) | patched (2.0.8). STSW_VARIANT: free (the WPFactory plugin sharing the folder),
other (another product under the same path)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("STSW_MODE", "patched")
VARIANT = os.environ.get("STSW_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/wp-content/plugins/support-ticket-system-for-woocommerce/readme.txt":
            title, who = "Support Ticket System for WooCommerce", "plugify"
            if VARIANT == "free":
                title, who = "Helpdesk Support Ticket System for WooCommerce", "wpcodefactory"
            elif VARIANT == "other":
                title, who = "Another Plugin", "someone"
            ver = "2.0.7" if MODE == "vuln" else "2.0.8"
            body = "=== %s ===\nContributors: %s\nStable tag: %s\n" % (title, who, ver)
            return self._send(200, body, "text/plain")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
