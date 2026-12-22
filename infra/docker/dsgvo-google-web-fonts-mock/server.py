#!/usr/bin/env python3
"""WordPress + DSGVO Google Web Fonts GDPR mock for CVE-2026-3535 (admin-ajax.php, home page, readme).

DSGVO_MODE  vuln (plugin active), inactive (plugin files present, action not registered),
            blocked (POST refused with 403, readme served),
            patched (plugin removed), catchall (every ajax action answers 200 "0")
DSGVO_THEME theme shown on the home page (default twentyseventeen)
DSGVO_PREFIX directory WordPress lives under (default "")
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("DSGVO_MODE", "patched")
THEME = os.environ.get("DSGVO_THEME", "twentyseventeen")
PREFIX = os.environ.get("DSGVO_PREFIX", "")
README = "=== DSGVO Google Web Fonts GDPR ===\nContributors: mlfactory\nStable tag: 1.1\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == PREFIX + "/":
            self._send(200, f'<html><link href="/wp-content/themes/{THEME}/style.css"></html>')
        elif self.path == PREFIX + "/wp-content/plugins/dsgvo-google-web-fonts-gdpr/readme.txt" and MODE in ("vuln", "inactive", "blocked"):
            self._send(200, README, "text/plain")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode(errors="replace"))
        if MODE == "blocked":
            self._send(403, "Forbidden")
        elif self.path != PREFIX + "/wp-admin/admin-ajax.php":
            self._send(404, "Not found")
        elif MODE == "catchall" or (MODE == "vuln" and form.get("action") == ["DSGVOGWPdownloadGoogleFonts"]):
            self._send(200, "0")
        else:
            self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
