#!/usr/bin/env python3
"""Autel MaxiCharger Single service of port 9002 (CVE-2026-8984, -8985), modelled on the CyberDanube advisory.

MAXICHARGER_MODE: vuln (fetches the URL of cmdid 1080001, never runs anything) patched (no /test) or
noinject (fetches the URL without a shell).
"""
import json
import os
import re
import urllib.request
from http.client import HTTPException
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("MAXICHARGER_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        try:
            payload = json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            payload = {}
        if MODE not in ("vuln", "noinject") or self.path != "/test":
            self._send(404, "Not found")
            return
        url = str((payload.get("data") or {}).get("url"))
        if payload.get("cmdid") == 1080001:
            injected = re.search(r"^;\s*wget [^#|]*?(http://\S+)", url)
            target = injected.group(1) if MODE == "vuln" and injected else "http://" + url
            try:
                urllib.request.urlopen(target, timeout=5).read()
            except (OSError, ValueError, HTTPException):
                pass
        self._send(200, "{}", "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
