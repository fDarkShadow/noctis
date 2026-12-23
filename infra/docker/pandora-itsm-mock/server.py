#!/usr/bin/env python3
"""Pandora ITSM version API (CVE-2026-75789, 75790, 75788, 107109).

ITSM_MODE: vuln (release 109), patched (release 111), other (a different product on include/api.php).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("ITSM_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", headers=()):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path != "/pandoraitsm/include/api.php" or parse_qs(url.query).get("info") != ["version"]:
            return self._send(404, "Not found")
        release = "111" if MODE == "patched" else "109"
        name = "Another Console" if MODE == "other" else "Pandora ITSM Enterprise Edition"
        self._send(200, f"{name} 5.0.{release} Build 260603 MR{release}", "text/html")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
