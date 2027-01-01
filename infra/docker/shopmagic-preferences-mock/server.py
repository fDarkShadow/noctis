#!/usr/bin/env python3
"""ShopMagic communication-preferences handler (CVE-2025-69093), replies as seen on WordPress with 4.7.2 / 4.7.3.

SHOPMAGIC_MODE: vuln (4.7.2: 302 to ?success=1 without token) or patched (4.7.3: 403 JSON).
VARIANT: absent (plugin missing, readme gone), catchall (every POST redirects to success=1), readme (old release
readme, handler not reachable).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

VULN = os.environ.get("SHOPMAGIC_MODE", "patched") == "vuln"
VARIANT = os.environ.get("VARIANT", "")
PREFIX = os.environ.get("PREFIX", "")
README = f"=== ShopMagic - email automation ===\nStable tag: {'4.7.2' if VULN else '4.7.3'}\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        data = body.encode()
        self.send_response(code)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _success(self):
        self._send(302, "", [("Location", f"{PREFIX}/wp-admin/admin-ajax.php?success=1")])

    def do_GET(self):
        if VARIANT != "absent" and self.path == f"{PREFIX}/wp-content/plugins/shopmagic-for-woocommerce/readme.txt":
            self._send(200, README)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode(errors="replace")
        action = parse_qs(raw).get("action", [""])[0]
        if VARIANT == "catchall":
            self._success()
        elif self.path != f"{PREFIX}/wp-admin/admin-ajax.php":
            self._send(404, "Not found")
        elif action != "communication-preferences" or VARIANT in ("absent", "readme"):
            self._send(400, "0")
        elif VULN:
            self._success()
        else:
            self._send(403, '{"success":false,"data":{"message":"Invalid request."}}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
