#!/usr/bin/env python3
"""Tautulli settings page token disclosure mock (CVE-2018-21031).

TAUTULLI_MODE: vuln (no login, settings page with a filled pms_token field) |
patched (authentication enabled: /settings redirects to /auth/login) |
notoken (no login but Plex not linked: pms_token field empty) |
blanket (honeypot: every path answers with the settings page)
TAUTULLI_BASE: install folder, default empty (web root)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("TAUTULLI_MODE", "patched")
BASE = os.environ.get("TAUTULLI_BASE", "").rstrip("/")
TOKEN = "" if MODE == "notoken" else "aB3dE5fG7hJ9kL1mN2pQ"
PAGE = ("<html><head><title>Tautulli - Settings</title></head><body>"
        "<label for=\"pms_token\">Plex.tv Account Token</label>"
        "<input type=\"text\" class=\"form-control\" id=\"pms_token\" name=\"pms_token\" value=\"%s\">"
        "</body></html>") % TOKEN


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "blanket":
            self._send(200, PAGE)
        elif path == BASE + "/settings":
            if MODE == "patched":
                self._send(303, "", [("Location", BASE + "/auth/login")])
            else:
                self._send(200, PAGE)
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
