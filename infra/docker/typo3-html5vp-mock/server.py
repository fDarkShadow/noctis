#!/usr/bin/env python3
"""TYPO3 html5videoplayer_powermail CVE-2026-77138 mock: a video list and a form-protected detail page.

HVPM_MODE=vuln reads the "submittedForms" cookie as PHP serialized data, patched ignores it (server-side state).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("HVPM_MODE", "patched") == "vuln"
FORM_UID = 3
HOME = ('<!DOCTYPE html>\n<!-- This website is powered by TYPO3 - inspiring people to share! -->\n'
        '<meta name="generator" content="TYPO3 CMS" />\n<a href="/video/intro">Intro video</a>\n'
        '<a href="/old-page">Old page</a>\n')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def _unlocked(self):
        match = re.search(r"submittedForms=([^;]*)", self.headers.get("Cookie") or "")
        if not VULN or not match:
            return False
        return f";i:{FORM_UID};" in unquote(match.group(1))

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/":
            self._send(200, HOME)
        elif path == "/video/intro":
            if self._unlocked():
                self._send(200, '<html><video src="/fileadmin/intro.mp4" controls></video></html>')
            else:
                self._send(302, "", [("Location", "/contact-form")])
        elif path == "/old-page":
            self._send(302, "", [("Location", "/")])
        elif path == "/contact-form":
            self._send(200, "<form></form>")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
