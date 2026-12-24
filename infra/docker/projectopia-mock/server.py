#!/usr/bin/env python3
"""Projectopia pages, add-contact AJAX action and readme.

PROJECTOPIA_MODE: vuln | nopages (vulnerable, no public page) | patched | other
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("PROJECTOPIA_MODE", "patched")
NONCE = "0a1b2c3d4e"
FORM_ERROR = (b'{"error":true,"message":"<div class=\\"cqpim-alert cqpim-alert-danger alert-display\\">'
              b'Please complete all fields.<\\/div>"}')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/wp-content/plugins/projectopia-core/readme.txt":
            name = "Another Plugin" if MODE == "other" else "Projectopia - Project Management Tool"
            version = "5.1.26" if MODE == "patched" else "5.1.24"
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (name, version), "text/plain")
        if self.path == "/client-register/" and MODE in ("vuln", "patched"):
            return self._send(200, '<script>var localisation = {"ajaxurl":"/wp-admin/admin-ajax.php",'
                                   '"global_nonce":"%s"};</script>' % NONCE)
        self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        if self.path != "/wp-admin/admin-ajax.php" or "action=pto_client_add_contact" not in body:
            return self._send(404, "Not found")
        if MODE == "vuln" and "pto_nonce=" + NONCE in body:
            return self._send(200, FORM_ERROR, "application/json")
        self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
