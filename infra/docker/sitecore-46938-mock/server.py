#!/usr/bin/env python3
"""Sitecore mock (CVE-2024-46938): login page, path disclosure and SPEAK bundle route.

vuln: web.config%23.js is served from the install folder. noleak: same, but no error message (default folder).
patched: the bundle route refuses the path. catchall: any bundle request returns a configuration (control must
reject)."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("SITECORE_MODE", "patched")
ROOT = "C:\\inetpub\\wwwroot\\sc.dev.local" if MODE == "noleak" else "D:\\web sites\\shop"
CONFIG = ('<?xml version="1.0"?>\n<configuration>\n  <configSections>\n'
          '    <section name="sitecore" type="Sitecore.Configuration.RuleBasedConfigReader, Sitecore.Kernel" />\n'
          '  </configSections>\n  <sitecore />\n</configuration>\n')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path == "/sitecore/login":
            return self._send(200, "<html><head><title>Sitecore</title></head><body>Sitecore Login</body></html>")
        if parts.path == "/-/speak/v1/bundles/bundle.js":
            f = parts.query[2:].replace("%20", " ")
            if MODE == "catchall":
                return self._send(200, CONFIG, "text/javascript")
            good = ROOT + "\\sitecore\\shell\\client\\..\\..\\..\\web.config%23.js"
            if MODE in ("vuln", "noleak") and f.lower() == good.lower():
                return self._send(200, CONFIG, "text/javascript")
            return self._send(200, "", "text/javascript")
        return self._send(404, "Not found", "text/plain")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if "ValidateXHtml" in self.path and MODE in ("vuln", "catchall"):
            return self._send(500, "<h2>Could not find a part of the path &#39;%s\\x\\x.txt&#39;.</h2>" % ROOT)
        return self._send(500, "<h2>Server Error</h2>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
