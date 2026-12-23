#!/usr/bin/env python3
"""Fabrik folder listing through the file upload element (CVE-2026-145519).

FABRIK_MODE: vuln (lists any folder), listing_off (4.7.9, listing closed), patched (4.7.10),
catchall (same folder list whatever is asked), other (not Fabrik).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("FABRIK_MODE", "patched")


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
        if url.path == "/administrator/components/com_fabrik/fabrik.xml" and MODE not in ("other", "catchall"):
            version = "4.7.10" if MODE == "patched" else "4.7.9"
            return self._send(200, f'<extension type="component">\n<name>com_fabrik</name>\n'
                                   f"<version>{version}</version>\n</extension>\n", "application/xml")
        query = parse_qs(url.query)
        if url.path == "/index.php" and query.get("method") == ["ajax_getFolders"]:
            root = '["bin","boot","dev","etc","home","usr","var"]'
            if MODE == "catchall" or (MODE == "vuln" and query.get("dir") == ["/"]):
                return self._send(200, root, "text/html")
            if MODE in ("vuln", "listing_off"):
                return self._send(200, "[]", "text/html")
        self._send(404, "Not found")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
