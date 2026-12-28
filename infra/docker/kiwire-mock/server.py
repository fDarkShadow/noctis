#!/usr/bin/env python3
"""Kiwire captive portal mock (CVE-2025-11189), rebuilt from the public disclosure.

KIWIRE_MODE: vuln (login-url becomes the redirect target) or patched (only http and https are accepted).
KIWIRE_VARIANT: script (the vulnerable target is written in the page instead of a header), echo (the value is
only shown as text in an error message) or other (another product with the same redirect).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("KIWIRE_MODE", "patched") == "vuln"
VARIANT = os.environ.get("KIWIRE_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/admin/":
            title = "Router" if VARIANT == "other" else "Kiwire Captive Portal"
            return self._send(200, f"<html><head><title>{title}</title></head><body>Sign in</body></html>")
        if url.path != "/login/huawei-wlc":
            return self._send(404, "Not found")
        target = parse_qs(url.query).get("login-url", [""])[0].replace("\r", "").replace("\n", "")
        if VARIANT == "echo":
            return self._send(200, f"<html><p>Invalid NAS for {html.escape(target)}</p></html>")
        if not VULN and not target.startswith(("http://", "https://")):
            return self._send(400, "Bad login-url")
        if VARIANT == "script":
            return self._send(200, f'<html><script>window.location.href = "{target}";</script></html>')
        return self._send(302, "", [("Location", target)])


if __name__ == "__main__":
    serve(Handler, HTTPServer)
