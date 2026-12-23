#!/usr/bin/env python3
"""Broken Link Checker (CVE-2026-18937). vuln: GET parameters overwrite WordPress globals (wp_version shows in the home page).
patched: 2.4.12, no overwrite. pretty: 2.4.11 with pretty permalinks (no overwrite, version only). legacy: 1.11.21, before the flawed code. other: another plugin."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("BLC_MODE", "patched")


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
        u = urlsplit(self.path)
        if u.path == "/wp-content/plugins/broken-link-checker/readme.txt":
            name = "Some Link Tool" if MODE == "other" else "Broken Link Checker"
            version = {"patched": "2.4.12", "legacy": "1.11.21"}.get(MODE, "2.4.11")
            # 2.4.12 ships with "Stable tag: 2.4.11"; only its changelog says 2.4.12
            return self._send(200, f"=== {name} ===\nContributors: managewp, wpmudev\nStable tag: {version if MODE == "legacy" else "2.4.11"}\n\n"
                                   f"== Changelog ==\n\n= {version} =\n* Fix\n", "text/plain")
        if u.path == "/":
            version = "6.7"
            if MODE == "vuln":
                version = parse_qs(u.query).get("wp_version", [version])[0].replace('"', "")
            # the request URL is echoed, as themes do: an echo must not count as proof
            return self._send(200, f'<html><head><meta name="generator" content="WordPress {version}" /></head>'
                                   f'<body><form action="{u.query.replace(chr(34), "")}"></form></body></html>')
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
