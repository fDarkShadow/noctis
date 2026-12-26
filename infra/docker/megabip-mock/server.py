#!/usr/bin/env python3
"""MegaBIP editor login page: title with the release (vuln 5.13, patched 5.20.2), notitle prints no release,
superbip is the successor product."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("MEGABIP_MODE", "patched")
PREFIX = os.environ.get("MEGABIP_PREFIX", "")
TITLES = {"vuln": "MegaBIP 5.13", "patched": "MegaBIP 5.20.2", "notitle": "MegaBIP", "superbip": "SuperBIP 6.08.4"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        ok = self.path == PREFIX + "/edytor/index.php"
        body = (f"<!DOCTYPE html><html><head><title>{TITLES[MODE]}</title></head><body>"
                "<form method=\"post\"><input name=\"login\"><input type=\"password\" name=\"haslo\"></form>"
                "</body></html>" if ok else "Not found").encode()
        self.send_response(200 if ok else 404)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
