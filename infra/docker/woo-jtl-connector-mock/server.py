#!/usr/bin/env python3
"""woo-jtl-connector readme mock. JTL_MODE: vuln | patched | stale | other."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("JTL_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/wp-content/plugins/woo-jtl-connector/readme.txt":
            return self._send(404, "Not found")
        title = "=== Another Plugin ===" if MODE == "other" else "=== JTL-Connector for WooCommerce ==="
        version = "2.4.5" if MODE == "patched" else "2.4.4"
        readme = title + "\r\nStable tag: " + version + "\r\n\r\n== Changelog ==\r\n"
        if MODE == "stale":
            # Stable tag left behind: the changelog already lists the fixed release
            readme += "\r\n= 2.4.5 =\r\n* release\r\n"
        return self._send(200, readme, "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
