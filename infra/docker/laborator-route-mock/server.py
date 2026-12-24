#!/usr/bin/env python3
"""WordPress with the Laborator Oxygen theme (CVE-2025-12886).

OX_MODE: vuln (6.0.8), patched (6.0.9), absent (another theme) or echo (catch-all server).
"""
import os
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

from mocklib import serve

MODE = os.environ.get("OX_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _form(self):
        length = int(self.headers.get("Content-Length") or 0)
        return {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode("utf-8", "replace")).items()}

    def _fetch(self, url):
        if url.startswith(("http://", "https://")):
            try:
                urllib.request.urlopen(url, timeout=5).read()
            except Exception:
                pass

    def do_GET(self):
        if MODE == "echo":
            return self._send(200, "<pre>" + self.requestline + "</pre>")
        if urlparse(self.path).path == "/wp-content/themes/oxygen/style.css":
            if MODE == "absent":
                return self._send(200, "/*\nTheme Name: Oxygen\nAuthor: Another Studio\nVersion: 1.2\n*/\n", "text/css")
            version = os.environ.get("OX_VERSION", "6.0.8" if MODE == "vuln" else "6.0.9")
            return self._send(200, "/*\nTheme Name: Oxygen\nAuthor: Laborator\nVersion: " + version + "\n*/\n", "text/css")
        self._send(404, "Not found")

    def do_POST(self):
        form = self._form()
        if MODE == "echo":
            return self._send(200, "<pre>" + self.requestline + "</pre>")
        if urlparse(self.path).path != "/wp-admin/admin-ajax.php" or form.get("action") != "laborator_calc_route":
            return self._send(400, "0")
        if MODE == "vuln":
            self._fetch(form.get("route_path", ""))
        self._send(200, "{}", "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
