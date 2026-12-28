#!/usr/bin/env python3
"""WordPress mock for CVE-2025-23769, -23786 and -23787 (LOT_PRODUCT picks the plugin)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

VULN = os.environ.get("WP_LOT6093_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT_PRODUCT", "")
VARIANT = os.environ.get("LOT_VARIANT", "")  # "other": another plugin's readme

# product: (readme path, vulnerable readme, fixed readme)
PLUGINS = {
    "mirror": ("/wp-content/plugins/content-mirror/Readme.txt",
               "=== Content Mirror ===\nStable tag: 1.2\n", "=== Content Mirror ===\nStable tag: 1.3\n"),
    "email": ("/wp-content/plugins/email-to-download/readme.txt",
              "=== Email to Download ===\nStable tag: 3.1.0\n", "=== Email to Download ===\nStable tag: 3.1.1\n"),
    # the 1.0.7 release ships a readme with a BOM, CRLF, no Stable tag and an older Version line
    "easybet": ("/wp-content/plugins/easy-bet/readme.txt",
                "\ufeff=== Easy Bet ===\r\nVersion: 1.0.6\r\n",
                "\ufeff=== Easy Bet ===\r\nVersion: 1.1.0\r\nStable tag: 1.1.0\r\n"),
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
                    return self._send(200, "=== Some Other Plugin ===\nStable tag: 1.0\n")
                return self._send(200, vuln if VULN else fixed)
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
