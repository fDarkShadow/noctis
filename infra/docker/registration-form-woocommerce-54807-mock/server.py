#!/usr/bin/env python3
"""Registration Form for WooCommerce mock for CVE-2026-54807. RFWC_MODE: vuln | patched | readme (no asset on the home page) | wpver (patched, asset versioned by WordPress) | other (another product only)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("RFWC_MODE", "patched")
VERSION = "1.0.9" if MODE in ("vuln", "readme") else "1.1.0"
SLUG = "registration-form-for-woocommerce"
ASSET = ""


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
        if path == "/":
            head = '<meta name="generator" content="WordPress 6.8.2"><script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>'
            if MODE == "other":
                head += '<link rel="stylesheet" href="/wp-content/plugins/another-plugin/assets/css/frontend.css?ver=1.0.0">'
            elif ASSET and MODE == "wpver":
                head = f'<link rel="stylesheet" href="{ASSET}?ver=6.8.2">'
            elif ASSET and MODE != "readme":
                head += f'<link rel="stylesheet" href="{ASSET}?ver={VERSION}">'
            self._send(200, f"<html><head>{head}</head><body>Home</body></html>")
        elif MODE != "other" and path == f"/wp-content/plugins/{SLUG}/readme.txt":
            self._send(200, f"=== Registration Form for WooCommerce ===\nStable tag: {VERSION}\n", "text/plain")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
