#!/usr/bin/env python3
# Mock for MedDream PACS CVE-2018-25374.
# MEDDREAM_MODE: vuln | patched (path refused) | catchall (win.ini for any path) |
# other (no MedDream marker, but the same traversal answer).
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("MEDDREAM_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/Pacs/login.php":
            self._send(200, "<title>%s</title>" % ("Archive" if MODE == "other" else "MedDream PACS Server"))
            return
        ini = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n"
        path = unquote(url.query)
        if url.path == "/Pacs/nocache.php":
            if MODE == "catchall" or (MODE in ("vuln", "other") and path.startswith("path=\\..\\") and path.endswith("\\Windows\\win.ini")):
                self._send(200, ini, "application/octet-stream")
                return
        self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
