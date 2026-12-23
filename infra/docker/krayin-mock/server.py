#!/usr/bin/env python3
# Krayin CRM installer (CVE-2026-41452), shaped on 2.2.4 (vuln) and 2.2.8 (patched).
# KRAYIN_MODE=fresh: not yet installed (installer open to everyone, not reported).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("KRAYIN_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    PAGE = (
        "<!DOCTYPE html><html><head><title>Krayin Installer</title></head><body>"
        "<img src='/installer/build/assets/krayin-logo-4636add7.svg'>"
        "<script>this.$axios.post('http://h/install/api/admin-config-setup')</script>"
        "</body></html>"
    )

    def do_GET(self):
        if self.path != "/install":
            return self._send(404, "Not found")
        ajax = self.headers.get("X-Requested-With", "") == "XMLHttpRequest"
        if MODE == "fresh" or (MODE == "vuln" and ajax):
            self._send(200, self.PAGE)
        elif MODE == "patched" and ajax:
            self._send(403, "Forbidden")
        else:
            self._send(302, "Redirecting", headers=[("Location", "/admin/dashboard")])


if __name__ == "__main__":
    serve(Handler, HTTPServer)
