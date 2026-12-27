#!/usr/bin/env python3
"""KLiK SocialMediaWebsite password reset page (CVE-2024-26472, CVE-2024-26473).

KLIK_MODE: vuln (selector printed as is), patched (selector escaped),
other (another application that also reflects the parameter).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("KLIK_MODE", "patched")
PREFIX = os.environ.get("KLIK_PREFIX", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path != PREFIX + "/create-new-pwd.php":
            return self._send(404, "<title>404 Not Found</title>")
        q = parse_qs(url.query)
        selector = q.get("selector", [""])[0]
        validator = q.get("validator", [""])[0]
        if MODE != "vuln":
            selector = html.escape(selector)
        if not selector or not validator:
            form = "<h5 class='text-danger'>Could not validate your request!</h5>"
        elif all(c in "0123456789abcdefABCDEF" for c in validator):
            form = f'<input type="hidden" name="selector" value="{selector}">'
        else:
            form = ""
        title = "Reset Password | Other App" if MODE == "other" else "Reset Password | KLiK"
        text = "Choose a password" if MODE == "other" else "Create a new password to access your account"
        self._send(200, f"<!DOCTYPE html><html><head><title>{title}</title></head><body><p>{text}</p>{form}</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
