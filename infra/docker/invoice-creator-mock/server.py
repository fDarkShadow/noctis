#!/usr/bin/env python3
"""Invoice Generator mock. INVOICE_MODE: vuln | patched | blocked (1.0.0 readme, AJAX refused) | echo (marker on every POST)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("INVOICE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/wp-content/plugins/invoice-creator/readme.txt" and MODE != "echo":
            v = "1.0.1" if MODE == "patched" else "1.0.0"
            return self._send(200, "=== Invoice Generator  ===\nStable tag: %s\n" % v)
        self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        action = next((p[7:] for p in body.split("&") if p.startswith("action=")), "")
        ok = '{"edit":true,"message":"Account edit success"}'
        if MODE == "echo" or (MODE == "vuln" and action == "pravel_invoice_edit_account"):
            return self._send(200, ok, "text/html; charset=UTF-8")
        if MODE == "blocked":
            return self._send(403, "Forbidden")
        self._send(400, "0", "text/html; charset=UTF-8")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
