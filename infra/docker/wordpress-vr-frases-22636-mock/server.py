#!/usr/bin/env python3
"""WordPress with VR-Frases (CVE-2025-22636), version test. vuln: 3.0.1. patched: 4.1.0.
MOCK_VARIANT: v401 (4.0.1, affected), v402 (4.0.2: same Stable tag, ships the loader), other (another plugin's readme)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

VULN = os.environ.get("VRF_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/wp-content/plugins/vr-frases/readme.txt":
            title = "Some Other Plugin" if VARIANT == "other" else "VR-Frases"
            tag = "4.0.1" if VARIANT in ("v401", "v402", "other") else ("3.0.1" if VULN else "4.1.0")
            return self._send(200, "=== %s ===\nContributors: x\nStable tag: %s\n" % (title, tag), "text/plain")
        if path == "/wp-content/plugins/vr-frases/includes/vr-frases-loader.php" and VARIANT == "v402":
            return self._send(200, "")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
