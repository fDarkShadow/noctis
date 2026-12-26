#!/usr/bin/env python3
"""WordPress with PDF Generator Addon for Elementor (CVE-2025-24569).

PDFGEN_MODE: vuln (1.7.5, reads rtw_pdf_file as sent), patched (2.0.1, serves no outside file),
readme (1.7.5 announced, no file comes back),
vuln200 (2.0.0, reads rtw_pdf_file as sent),
readme200 (2.0.0 announced, no file comes back), catchall (returns a passwd file to every request, readme of a fixed release)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("PDFGEN_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
README = "=== PDF Generator Addon for Elementor Page Builder ===\nContributors: redefiningtheweb\nStable tag: %s\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        name = query.get("rtw_pdf_file", [""])[0]
        if url.path == "/wp-content/plugins/pdf-generator-addon-for-elementor-page-builder/README.txt":
            self._send(200, README % ({"vuln": "1.7.5", "readme": "1.7.5", "vuln200": "2.0.0", "readme200": "2.0.0"}.get(MODE, "2.0.1")))
        elif MODE == "catchall":
            self._send(200, PASSWD)
        elif MODE in ("vuln", "vuln200") and "rtw_generate_pdf" in query and name.startswith("../") and name.endswith("/etc/passwd"):
            self._send(200, PASSWD, "application/pdf")
        else:
            self._send(200, "<html><body>Home</body></html>", "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
