#!/usr/bin/env python3
"""Export WP Page to Static HTML mock. Modes: vuln (cookie jar public), readme (4.3.4 layout, no jar), patched (5.0.0), catchall (same jar on every path), testcookie (jar without login cookie)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote
from mocklib import serve

MODE = os.environ.get("EXPORT_WP_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    JAR = ("# Netscape HTTP Cookie File\n# https://curl.se/docs/http-cookies.html\n\n"
           "#HttpOnly_127.0.0.1\tFALSE\t/\tFALSE\t0\twordpress_logged_in_0123456789abcdef0123456789abcdef\tadmin%7C1%7Cmock\n")
    TEST_ONLY = "# Netscape HTTP Cookie File\n\n127.0.0.1\tFALSE\t/\tFALSE\t0\twordpress_test_cookie\tWP%20Cookie%20check\n"

    def do_GET(self):
        base = "/wp-content/plugins/export-wp-page-to-static-html/README.txt"
        jar = "/wp-content/uploads/exported_html_files/cookie.txt"
        if MODE == "catchall":
            return self._send(200, self.JAR, "text/plain")
        if self.path == jar and MODE in ("vuln", "testcookie"):
            return self._send(200, self.JAR if MODE == "vuln" else self.TEST_ONLY, "text/plain")
        if self.path == base and MODE in ("readme", "patched", "testcookie"):
            tag = {"readme": "4.3.3", "patched": "5.0.0", "testcookie": "5.0.0"}[MODE]
            return self._send(200, "=== Export WP Page to Static HTML & PDF ===\nStable tag: %s\n" % tag, "text/plain")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
