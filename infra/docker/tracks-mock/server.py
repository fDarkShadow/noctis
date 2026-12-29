#!/usr/bin/env python3
"""Tracks sign-in page footer (CVE-2024-41805).

TRACKS_MODE: vuln / patched / other.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("TRACKS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path != "/login":
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        version = "2.7.1" if MODE == "patched" else "2.7"
        link = "https://example.org/" if MODE == "other" else "https://www.getontracks.org/"
        data = ('<!DOCTYPE html><html><head><title>TRACKS::Login</title></head><body>\n<div class="footer">\n'
                '    Tracks %s (247caf6 @ 2024-06-17)\n    <a href="%s">Website</a>\n</div></body></html>\n'
                % (version, link)).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
