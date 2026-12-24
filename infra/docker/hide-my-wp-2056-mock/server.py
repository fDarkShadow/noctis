#!/usr/bin/env python3
"""Mock of a WordPress site running the WP Ghost (Hide My WP Ghost) plugin.

HMWP_MODE: vuln (flaw answers), version (old readme, flaw blocked), patched, other (not this plugin).
"""
import os
import hashlib
import ssl
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("HMWP_MODE", "patched")
SLUG = "hide-my-wp"
VERSION = {"vuln": "5.4.01", "version": "5.4.01", "nolicense": "5.4.01"}.get(MODE, "5.4.02")
HEADER = "Some Other Plugin" if MODE == "other" else "WP Ghost (Hide My WP Ghost)"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _readme(self):
        self._send(200, f"=== {HEADER} ===\nContributors: x\nStable tag: {VERSION}\n\n== Description ==\n")

    def do_GET(self):
        license_txt = b"WordPress - Web publishing software\n\nCopyright by the contributors\n"
        host = self.headers.get("Host", "")
        scheme = "https" if isinstance(self.connection, ssl.SSLSocket) else "http"
        home = f"{scheme}://{host}"
        if MODE == "catchall":
            self._send(200, license_txt)
        elif self.path == f"/wp-content/plugins/{SLUG}/readme.txt":
            self._readme()
        elif self.path == "/license.txt" and MODE != "nolicense":
            self._send(200, license_txt)
        elif self.path == "/":
            self._send(200, "<html></html>", "text/html", {"Link": f'<{home}/wp-json/>; rel="https://api.w.org/"'})
        elif MODE == "vuln" and self.path == f"/{home}/../html/license.txt":
            self._send(200, license_txt, "text/plain", {"ETag": f'"{hashlib.md5(license_txt).hexdigest()}"', "Pragma": "public"})
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
