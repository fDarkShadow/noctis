#!/usr/bin/env python3
"""ChamaWP payment page (1.0.12 unserializes the meta parameter, 1.0.13 refuses unsigned data) and readme."""
import base64
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("CHAMA_MODE", "patched") == "vuln"
NO_PAGE = os.environ.get("CHAMA_NO_PAGE") == "1"
VERSION = os.environ.get("CHAMA_VERSION", "1.0.12" if VULN else "1.0.13")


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
        url = urlsplit(self.path)
        q = parse_qs(url.query)
        if url.path == "/wp-content/plugins/chama/readme.txt":
            self._send(200, "=== ChamaWP - Monetize With Donations ===\nStable tag: " + VERSION + "\n", "text/plain")
        elif not NO_PAGE and (q.get("pagename") == ["payment"] or url.path == "/payment/"):
            html = "<html><body>"
            if VULN:
                data = base64.b64decode(q.get("meta", [""])[0]).decode(errors="replace")
                m = re.search(r's:11:"description";s:\d+:"([a-z0-9-]*)"', data)
                if m:
                    html += '<div class="chama-summary-label">' + m.group(1) + "</div>"
            self._send(200, html + "</body></html>")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
