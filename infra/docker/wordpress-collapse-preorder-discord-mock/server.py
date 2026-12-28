#!/usr/bin/env python3
"""WordPress mock for CVE-2025-26551 to -26555 (LOT_PRODUCT picks the plugin)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

VULN = os.environ.get("WP_LOT6127_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT_PRODUCT", "")
VARIANT = os.environ.get("LOT_VARIANT", "")  # "other": another plugin's readme

# product: (readme path, vulnerable readme, later readme)
PLUGINS = {
    "collapse": ("/wp-content/plugins/bootstrap-collapse/readme.txt",
                '=== Bootstrap collapse ===\nStable tag: 4.0\n\n== Changelog ==\n\n= 1.0 =\n* first\n\n= 1.0.4 =\n* fix\n\n== Upgrade Notice ==\n= 1.0.4= \nVersion 1.0.4 \n',
                '=== Bootstrap collapse ===\nStable tag: 4.0\n\n== Changelog ==\n\n= 1.0.4 =\n* fix\n\n= 1.0.5 =\n* fix\n'),
    "naver": ("/wp-content/plugins/badr-naver-syndication/readme.txt",
                '=== Naver Syndication V2 ===\nStable tag: 0.8.3\n',
                '=== Naver Syndication V2 ===\nStable tag: 0.8.4\n'),
    "preorder": ("/wp-content/plugins/wc-pre-order/readme.txt",
                '=== Pre Order Addon for WooCommerce - Advance Order/Backorder Plugin  ===\nStable tag: trunk\n\n== Changelog ==\n\n= 1.0.7 - June 24, 2024 =\n* Fix\n\n= 1.0.0 = \n* Initial release\n',
                '=== Pre Order Addon for WooCommerce - Advance Order/Backorder Plugin  ===\nStable tag: trunk\n\n== Changelog ==\n\n= 2.3 - June 24, 2025 =\n* Fix\n\n= 1.0.7 - June 24, 2024 =\n* Fix\n'),
    "discord": ("/wp-content/plugins/wp-discord-post/readme.txt",
                '=== WP Discord Post ===\nStable tag: 2.1.0\n',
                '=== WP Discord Post ===\nStable tag: 2.1.1\n'),
    "extender": ("/wp-content/plugins/debug-bar-extender/readme.txt",
                '=== Debug-Bar-Extender ===\nStable tag: trunk\n\n== ChangeLog ==\n\n= Version 0.5 =\n\n* filters\n\n= Version 0.4 =\n\n* style\n',
                '=== Debug-Bar-Extender ===\nStable tag: trunk\n\n== ChangeLog ==\n\n= Version 0.6 =\n\n* fix\n\n= Version 0.5 =\n\n* filters\n'),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if PRODUCT in PLUGINS:
            path, vuln, fixed = PLUGINS[PRODUCT]
            if urlsplit(self.path).path == path:
                if VARIANT == "other":
                    return self._send(200, "=== Some Other Plugin ===\nStable tag: 0.1\n\n= 0.1 =\n= Version 0.1 =\n")
                return self._send(200, vuln if VULN else fixed)
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
