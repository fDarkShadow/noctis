#!/usr/bin/env python3
"""WordPress-like mock serving the plugin readme.txt read by the lot 6300 version tests."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("LOT_MODE", "patched")
PRODUCT = os.environ.get("LOT_PRODUCT", "")
PREFIX = os.environ.get("LOT_PREFIX", "")
VARIANT = os.environ.get("LOT_VARIANT", "")

# CVE -> (plugin slug, readme title, affected version, fixed version)
PLUGINS = {
    "CVE-2025-39362": ("mollie-payments-for-woocommerce", "Mollie Payments for WooCommerce", "8.0.2", "8.0.3"),
    "CVE-2025-39554": ("ai-text-to-speech", "AI Text to Speech - TTS Plugin For WordPress", "3.0.3", "3.0.4"),
    "CVE-2025-39561": ("loginwp-pro", "LoginWP Pro", "4.0.8.5", "4.0.8.6"),
    "CVE-2025-39483": ("eventer", "Eventer", "3.9.9", "3.9.9.1"),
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
        path = urlsplit(self.path).path
        if PRODUCT in PLUGINS:
            slug, title, old, new = PLUGINS[PRODUCT]
            if path == f"{PREFIX}/wp-content/plugins/{slug}/readme.txt":
                if VARIANT == "other":
                    return self._send(200, "=== Some Other Plugin ===\nStable tag: 1.0.0\n")
                version = old if MODE == "vuln" else new
                return self._send(200, f"=== {title} ===\nStable tag: {version}\n")
        if path == "/":
            return self._send(200, "<html><body>Home</body></html>", "text/html")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
