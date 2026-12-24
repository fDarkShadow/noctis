#!/usr/bin/env python3
"""Frontis Blocks custom/v1/proxy-image (CVE-2025-68030).

FRONTIS_MODE: vuln, patched (1.1.6, route refused), norest (1.1.5, REST API closed), other (plugin absent).
"""
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("FRONTIS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _fetch(self, url):
        with urllib.request.urlopen(url, timeout=5) as r:
            return r.read()

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/wp-content/plugins/frontis-blocks/readme.txt" and MODE != "other":
            ver = "1.1.6" if MODE == "patched" else "1.1.5"
            return self._send(200, "=== Frontis Blocks \u2013 Gutenberg Blocks ===\nStable tag: %s\n" % ver, "text/plain")
        query = parse_qs(url.query)
        route = query.get("rest_route", [""])[0]
        if MODE == "norest" and route:
            return self._send(401, '{"code":"rest_disabled"}', "application/json")
        if route != "/custom/v1/proxy-image" or MODE == "other":
            return self._send(404, '{"code":"rest_no_route"}', "application/json")
        if MODE == "patched":
            return self._send(401, '{"code":"rest_forbidden"}', "application/json")
        target = query.get("url", [""])[0]
        if not target.startswith("http"):
            if "application/json" in self.headers.get("Accept", ""):
                return self._send(500, '{"code":"internal_server_error"}', "application/json")
            return self._send(500, "<p>Erreur critique.</p>")
        try:
            return self._send(200, self._fetch(target))
        except OSError:
            return self._send(500, "<p>There has been a critical error on this website.</p>")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
