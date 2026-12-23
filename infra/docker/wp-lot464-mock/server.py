#!/usr/bin/env python3
"""Mock of three WordPress plugin readmes (CVE-2026-88795, -62101, -62108).

LOT464_MODE: vuln, patched (fixed releases), other (another product's readme
under the same paths)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("LOT464_MODE", "patched")

# slug: (readme title, last affected version, fixed version)
PLUGINS = {
    "wpshopgermany-it-recht-kanzlei": ("wpShopGermany IT-RECHT KANZLEI", "2.3", "2.4"),
    "eduadmin-booking": ("EduAdmin Booking", "5.4.2", "6.0.0"),
    "headless-single-sign-on": ("Headless SSO Plugin for WP", "1.7.0", "1.7.1"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        for slug, (title, affected, fixed) in PLUGINS.items():
            if path == "/wp-content/plugins/%s/readme.txt" % slug:
                if MODE == "other":
                    title = "Some Other Plugin"
                version = fixed if MODE == "patched" else affected
                return self._send(200, "=== %s ===\r\nContributors: x\r\nStable tag: %s\r\n" % (title, version),
                                  "text/plain")
        if path == "/":
            return self._send(200, "<html><body>WordPress</body></html>")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
