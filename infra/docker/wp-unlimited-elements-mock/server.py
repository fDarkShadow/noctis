#!/usr/bin/env python3
"""Unlimited Elements readme mock. MOCK_MODE: vuln (2.0.16), patched (2.0.17), stale (patched, old Stable tag),
1.5 (old changelog format), ver:X.Y.Z
(changelog announcing that release, 1.5.x format), other."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")


def readme():
    name = "Some Other Plugin" if MODE == "other" else "Unlimited Elements For Elementor"
    top = "2.0.16" if MODE in ("vuln", "other") else "2.0.17"
    if MODE.startswith("ver:"):
        return ("=== %s ===\r\nStable tag: 1.0\r\n\r\n== Changelog ==\r\n\r\n\r\nversion %s: 2024-01-18:\r\n\r\n* Fix\r\n") % (name, MODE[4:])
    if MODE == "1.5":
        return ("=== %s ===\r\nStable tag: 1.0.2\r\n\r\n== Changelog ==\r\n\r\nversion 1.5.101: 2024-04-03\r\n\r\n* Fix\r\n") % name
    return ("=== %s ===\r\nContributors: unitecms\r\nStable tag: 1.0.2\r\n\r\n== Changelog ==\r\n\r\n\r\n"
            "=  %s - 2026-07-30 =\r\n\r\n* Fix: something\r\n\r\n= 1.0.1 - 2018-01-01 =\r\n") % (name, top)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        found = self.path == "/wp-content/plugins/unlimited-elements-for-elementor/readme.txt"
        body = (readme() if found else "Not found").encode()
        self.send_response(200 if found else 404)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
