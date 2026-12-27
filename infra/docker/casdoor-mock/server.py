#!/usr/bin/env python3
"""Casdoor home page and its build date (CVE-2024-41658).

CASDOOR_MODE: vuln / patched / other.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("CASDOOR_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        return "beegoServer:1.12.3"

    def do_GET(self):
        name = "Other" if MODE == "other" else "Casdoor"
        date = {"patched": "Tue, 19 Mar 2024 11:25:19 GMT"}.get(MODE, "Mon, 18 Mar 2024 15:15:53 GMT")
        data = ('<!doctype html><html lang="en"><head><meta name="description" content="%s - An Identity and '
                'Access Management (IAM) / Single-Sign-On (SSO) platform with web UI supporting OAuth 2.0"/>'
                '<title>%s</title></head><body></body></html>' % (name, name)).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Last-Modified", date)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
