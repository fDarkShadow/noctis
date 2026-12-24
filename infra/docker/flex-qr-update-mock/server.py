#!/usr/bin/env python3
"""Flex QR Code Generator update_qr_code mock (CVE-2025-12673).
FLEXQR_MODE: vuln (1.2.7), patched (1.2.8), other (another plugin), blocked (1.2.7 readme, admin-ajax refused)."""
import json, os, re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

MODE = os.environ.get("FLEXQR_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, obj):
        self._send(code, json.dumps(obj, separators=(",", ":")).replace("/", "\\/"), "application/json")

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")

    def do_GET(self):
        if urlsplit(self.path).path == "/wp-content/plugins/flex-qr-code-generator/readme.txt" and MODE != "other":
            version = "1.2.7" if MODE in ("vuln", "blocked") else "1.2.8"
            self._send(200, "# Flex QR Code Generator\nStable tag: %s\n" % version, "text/plain")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        form = parse_qs(self._body())
        if urlsplit(self.path).path == "/wp-admin/admin-ajax.php" and MODE == "vuln" and form.get("action") == ["flexqr_update_qr"]:
            self._json(200, {"success": False, "data": {"message": "QR code not found."}})
        else:
            self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
