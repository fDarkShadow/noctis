#!/usr/bin/env python3
"""WordPress with Directorist (CVE-2025-2224).

DIR2224_MODE: vuln (8.2 renewal handler), patched (8.3: the request is ignored), other (no Directorist),
legacy (7.0: every renewal request is redirected, with or without a token),
redirect_all (every request is redirected with renew=token_expired), version (8.2 readme, handler not reachable).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("DIR2224_MODE", "patched")
README = "\ufeff=== Directorist: AI-Powered Business Directory Plugin with Classified Ads Listings ===\nStable tag: {}\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body=b"", headers=()):
        self.send_response(code)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _expired(self):
        self._send(302, headers=[("Location", "http://site.example/dashboard/?renew=token_expired")])

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if MODE == "redirect_all":
            return self._expired()
        if url.path == "/wp-content/plugins/directorist/readme.txt" and MODE != "other":
            version = {"patched": "8.3", "legacy": "7.0"}.get(MODE, "8.2")
            return self._send(200, README.format(version).encode(), [("Content-Type", "text/plain")])
        if url.path == "/":
            if MODE == "legacy" and query.get("atbdp_action") == ["renew"]:
                return self._expired()
            if (MODE == "vuln" and query.get("atbdp_action") == ["renew"] and "atbdp_listing_id" in query
                    and "token" in query and "renew_from" not in query):
                return self._expired()
            return self._send(200, b"<html><body>Home</body></html>", [("Content-Type", "text/html")])
        self._send(404, b"Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
