#!/usr/bin/env python3
"""Ivanti Avalanche console and SmartDeviceServer mock (CVE-2024-38653, 47008, 47009).

MOCK_MODE: vuln (login page 6.4.3, PUT /mdm/checkin fetches external entities), patched (6.4.5, entities
refused), readable (/mdm/checkin answers GET with 200), other (another console). MOCK_AV_VERSION overrides the announced build.
"""
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/AvalancheWeb/login.jsf":
            title = "Another console" if MODE == "other" else "Avalanche - User Login"
            version = os.environ.get("MOCK_AV_VERSION") or ("6.4.5.100" if MODE == "patched" else "6.4.3.602")
            return self._send(200, '<html><head><title>%s</title><link rel="stylesheet" '
                                   'href="/AvalancheWeb/css/login.css?v=%s"/></head></html>' % (title, version))
        if path == "/mdm/checkin" and MODE == "readable":
            return self._send(200, "a file")
        if path == "/mdm/checkin" and MODE != "other":
            return self._send(405, "Method Not Allowed")
        return self._send(404, "Not found")

    def do_PUT(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode("utf-8", "replace")
        if urlsplit(self.path).path != "/mdm/checkin" or MODE == "other":
            return self._send(404, "Not found")
        m = re.search(r'<!ENTITY % \S+ SYSTEM "(http://[^"]+)"', body)
        if m and MODE in ("vuln", "readable"):
            try:
                urllib.request.urlopen(m.group(1), timeout=5).read()
            except OSError:
                pass
        return self._send(200, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
