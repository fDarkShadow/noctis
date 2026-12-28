#!/usr/bin/env python3
"""Get Quote For Woocommerce: vuln, patched (handler refuses anonymous visitors), waf (every POST is refused with the same words)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("GQ_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body="", ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _route(self, method):
        form = ""
        if method == "POST":
            form = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        url = urlsplit(self.path)
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        query = parse_qs(url.query, keep_blank_values=True)
        if path == "/wp-admin/admin-ajax.php" and method == "POST":
            if MODE == "waf" or (MODE == "vuln" and "ct_tepfw_update_email" in parse_qs(form)):
                return self._send(200, "Security Violated !")
            return self._send(400, "0")
        if path == "/wp-content/plugins/get-a-quote-for-woocommerce/readme.txt":
            return self._send(200, "=== Get Quote For Woocommerce - Request A Quote For Woocommerce ===\nStable tag: 1.0.0\n", "text/plain")
        return self._send(404, "Not found")

    def do_GET(self): self._route("GET")

    def do_POST(self): self._route("POST")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
