#!/usr/bin/env python3
"""Dahua EIMS capture_handle.action (CVE-2024-13985).

EIMS_MODE: vuln (runs curl/wget), patched (login required), other (not EIMS).
"""
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("EIMS_MODE", "patched")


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
        if url.path == "/":
            return self._send(200, "<title>%s</title>" % ("Welcome" if MODE == "other" else "eims"))
        if url.path != "/config/asst/system_setPassWordValidate.action/capture_handle.action":
            return self._send(404, "Not found")
        if MODE == "patched":
            return self._send(302, "login")
        command = parse_qs(url.query).get("captureCommand", [""])[0]
        target = re.search(r"https?://\S+", command)
        if command.startswith("curl ") and target:
            try:
                self._fetch(target[0])
            except OSError:
                pass
        self._send(200, "")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
