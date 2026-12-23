#!/usr/bin/env python3
# Mock of WordPress with Riaxe Product Customizer (CVE-2026-3596).
# vuln: 2.1.2 answers the anonymous install-imprint action. patched: a later release that
# refuses anonymous calls. newer: later release number that still answers. noplugin: no
# plugin. catchall: every POST gets the same JSON.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("RIAXE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/wp-content/plugins/riaxe-product-customizer/readme.txt" and MODE in ("vuln", "patched", "newer"):
            version = "2.1.2" if MODE == "vuln" else "2.2.0"
            return self._send(200, f"=== Riaxe Product Customizer ===\nStable tag: {version}\n")
        self._send(404, "Not found\n")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("latin-1")
        answer = '{"status":0,"message":"Missing required information."}'
        if MODE == "catchall":
            return self._send(200, answer, "text/html")
        if self.path == "/wp-admin/admin-ajax.php" and body == "action=install-imprint" and MODE in ("vuln", "newer"):
            return self._send(200, answer, "text/html")
        self._send(400, "0", "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
