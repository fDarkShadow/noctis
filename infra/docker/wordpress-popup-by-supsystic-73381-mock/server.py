#!/usr/bin/env python3
"""Popup by Supsystic (CVE-2026-73381). vuln: class::method actions skip the permission check.
patched: 1.13.1, "::" actions ignored. hidden: 1.13.0 with admin-ajax.php blocked. other: another plugin."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("PPS_MODE", "patched")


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
        if u.path == "/wp-content/plugins/popup-by-supsystic/readme.txt":
            name = "Popup Maker" if MODE == "other" else "Smart Popup by Supsystic"
            version = "1.13.1" if MODE == "patched" else "1.13.0"
            return self._send(200, f"=== {name} ===\nContributors: supsystic.com\nStable tag: {version}\n", "text/plain")
        if u.path == "/wp-admin/admin-ajax.php":
            if MODE == "hidden":
                return self._send(403, "Forbidden")
            action = parse_qs(u.query).get("action", [""])[0]
            if action == "getUpdatedStats":
                return self._send(200, "You have no permissions to view this page")
            if MODE == "vuln" and action == "statisticsControllerPps::getUpdatedStats":
                return self._send(200, '{"code":0,"error":true,"errors":["Invalid ID"],"messages":[],"html":"","data":[]}')
            return self._send(400, "0")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
