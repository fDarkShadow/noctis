#!/usr/bin/env python3
"""Cost Calculator Builder (CVE-2025-12529): vuln 3.6.3 + PRO readme, patched 3.6.4 + PRO, assets (PRO seen on the home page), free (no PRO), other plugin."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("CCB_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        pro = "/wp-content/plugins/cost-calculator-builder-pro/"
        if path == "/wp-content/plugins/cost-calculator-builder/readme.txt":
            name = "Some Other Plugin" if MODE == "other" else "Cost Calculator Builder"
            ver = "3.6.4" if MODE == "patched" else "3.6.3"
            self._send(200, "=== %s ===\nStable tag: %s\n" % (name, ver), "text/plain")
        elif path == pro + "readme.txt" and MODE in ("vuln", "patched", "other"):
            self._send(200, "=== Cost Calculator Builder PRO ===\nStable tag: 3.6.0\n", "text/plain")
        elif path == "/" and MODE == "assets":
            self._send(200, '<html><head><script src="%sfrontend/dist/bundle.js?ver=3.6.0"></script></head></html>' % pro)
        elif path == "/":
            self._send(200, "<html><head></head></html>")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
