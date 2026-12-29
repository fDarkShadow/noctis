#!/usr/bin/env python3
"""DNN DnnImageHandler.ashx mode=file&Url= (CVE-2025-32372).

DNN_MODE=vuln accepts a URL whose host merely starts with the site alias (the request Host name) and
answers an empty image body, as the failed download does; patched compares the host exactly. A refused
URL returns a small placeholder image in both.
DNN_ALIAS overrides the site alias (a site scanned under a name that is not its alias).
DNN_VARIANT: "allempty" every Url gets an empty body; "catchall" every path answers the placeholder.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("DNN_MODE", "patched") == "vuln"
ALIAS = os.environ.get("DNN_ALIAS", "")
VARIANT = os.environ.get("DNN_VARIANT", "")
PNG = b"\x89PNG\r\n\x1a\nNOCTIS-PLACEHOLDER-1x1"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        if VARIANT == "catchall":
            return self._send(200, PNG, "image/png")
        if parts.path != "/DnnImageHandler.ashx":
            return self._send(404, b"Not found", "text/html")
        url = parse_qs(parts.query).get("Url", [""])[0]
        host = (urlsplit(url).hostname or "").lower()
        alias = (ALIAS or self.headers.get("Host", "").rsplit(":", 1)[0]).lower()
        accepted = host.startswith(alias) if VULN else host == alias
        if VARIANT == "allempty" or (url and accepted):
            return self._send(200, b"", "image/png")
        self._send(200, PNG, "image/png")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
