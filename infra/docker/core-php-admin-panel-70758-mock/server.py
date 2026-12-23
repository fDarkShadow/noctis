#!/usr/bin/env python3
"""core-php-admin-panel CVE-2025-70758: add_customer.php behind a login redirect.

COREPHP_OTHER=1: another application that redirects the same way with its own page."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

VULN = os.environ.get("COREPHP_MODE", "patched") == "vuln"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path != "/add_customer.php":
            return self._send(404, "Not found")
        form = '<h2>Add Customers</h2><form id="customer_form"><input type="text" name="f_name"></form>'
        if os.environ.get("COREPHP_OTHER") == "1":
            form = '<form id="signup"><input name="email"></form>'
        data = form.encode() if VULN else b""
        self.send_response(302)
        self.send_header("Location", "login.php")
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
