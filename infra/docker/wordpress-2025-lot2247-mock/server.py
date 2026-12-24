#!/usr/bin/env python3
"""WordPress-like mock for the lot 2247 CVE tests (version files of two plugins, one theme, one add-on)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("LOT_MODE", "patched")
PRODUCT = os.environ.get("LOT_PRODUCT", "")

# product -> (path, template, affected version, fixed version)
FILES = {
    "CVE-2025-39481": ("/wp-content/plugins/eventer/readme.txt", "=== Eventer ===\nStable tag: %s\n", "3.11.3", "3.11.4"),
    "CVE-2024-11135": ("/wp-content/plugins/eventer/readme.txt", "=== Eventer ===\nStable tag: %s\n", "3.9.8", "3.9.8.1"),
    "CVE-2025-39484": ("/wp-content/themes/entrada/style.css", "/*\nTheme Name: Entrada\nVersion: %s\n*/\n", "5.7.7", "5.7.8"),
    "CVE-2025-39496": (
        "/wp-content/plugins/woofilter-pro/readme.txt",
        "=== WooCommerce Product Filter PRO ===\nStable tag: %s\n",
        "2.9.5",
        "2.9.6",
    ),
}


def other(product):
    """Same path, a different product carrying an old version number."""
    if product.startswith("CVE-2025-39484"):
        return "/*\nTheme Name: Twenty Twenty\nVersion: 1.0\n*/\n"
    if "Eventer" in FILES[product][1]:
        return "=== Eventer ===\nStable tag: 0.1.1\nShortcodes\n* [eventer_submit_form]\n"
    return "=== Some Other Plugin ===\nStable tag: 1.0.0\n"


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
        if PRODUCT in FILES and path == FILES[PRODUCT][0]:
            _, template, old, new = FILES[PRODUCT]
            if MODE == "other":
                return self._send(200, other(PRODUCT))
            return self._send(200, template % (old if MODE == "vuln" else new))
        if path == "/":
            return self._send(200, "<html><body>Home</body></html>", "text/html")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
