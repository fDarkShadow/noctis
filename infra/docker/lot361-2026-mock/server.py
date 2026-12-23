#!/usr/bin/env python3
"""Branda plugin readme (CVE-2026-11551) and SP LMS component manifest (CVE-2026-48909)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

VULN = os.environ.get("LOT361_MODE", "patched") == "vuln"
OTHER = os.environ.get("LOT361_OTHER") == "1"  # neither extension installed
BRANDA = os.environ.get("LOT361_BRANDA") or ("3.4.29" if VULN else "3.4.31")
SPLMS = os.environ.get("LOT361_SPLMS") or ("4.1.3" if VULN else "4.1.4")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if OTHER:
            return self._send(200, "<html><body>Just another site</body></html>")
        if path == "/wp-content/plugins/branda-white-labeling/readme.txt":
            return self._send(200, "=== Branda - White Label & Branding ===\nContributors: wpmudev\n"
                              f"Requires PHP: 7.4\nStable tag: {BRANDA}\n", "text/plain")
        if path == "/administrator/components/com_splms/splms.xml":
            return self._send(200, '<?xml version="1.0" encoding="utf-8"?>\n<extension type="component" method="upgrade">\n'
                              f"\t<name>com_splms</name>\n\t<version>{SPLMS}</version>\n</extension>\n", "application/xml")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
