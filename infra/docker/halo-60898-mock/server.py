#!/usr/bin/env python3
"""Halo mock for CVE-2025-60898 (thumbnail via-uri endpoint). HALO_MODE: vuln (2.21 requests the address),
patched (2.22 only redirects), other (not Halo)."""
import os
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("HALO_MODE", "patched")
VERSION = os.environ.get("HALO_VERSION", "2.21.10" if MODE == "vuln" else "2.22.14")
VIA_URI = "/apis/api.storage.halo.run/v1alpha1/thumbnails/-/via-uri"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body=b"", headers=None):
        self.send_response(code)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "other":
            if url.path == "/":
                self._send(200, b"<html><head><title>Home</title></head></html>", {"Content-Type": "text/html"})
            else:
                self._send(404, b"Not found")
        elif url.path == "/":
            page = f'<html><head><meta content="Halo {VERSION}" name="generator"/></head><body>Blog</body></html>'
            self._send(200, page.encode(), {"Content-Type": "text/html;charset=UTF-8"})
        elif url.path == VIA_URI:
            query = parse_qs(url.query)
            uri = query.get("uri", [""])[0]
            if not uri or "size" not in query:
                self._send(400)
                return
            if MODE == "vuln" and uri.startswith(("http://", "https://")):
                try:
                    urllib.request.urlopen(urllib.request.Request(uri, headers={"Range": "bytes=0-0"}), timeout=5).read()
                except OSError:
                    pass
            self._send(307 if MODE == "vuln" else 302, headers={"Location": uri})
        else:
            self._send(404, b"Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
