#!/usr/bin/env python3
"""Umbraco back-office authorization endpoint mock (CVE-2026-117553).

UMBRACO_MODE: vuln (17.7.1: form_post accepted) / patched (17.7.2: only "query") /
catchall (another product redirecting everything to a login page).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, quote, urlsplit

from mocklib import serve

MODE = os.environ.get("UMBRACO_MODE", "patched")
PATH = "/umbraco/management/api/v1/security/back-office/authorize"
UNSUPPORTED = (
    "error:invalid_request\nerror_description:The specified 'response_mode' is not supported.\n"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", headers=()):
        data = body.encode()
        self.send_response(code)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Type", "text/plain;charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        login = [("Location", "/umbraco/login?ReturnUrl=" + quote(self.path, safe=""))]
        if MODE == "catchall":
            return self._send(302, headers=login)
        if url.path != PATH:
            return self._send(404, "Not found")
        q = {k: v[0] for k, v in parse_qs(url.query).items()}
        allowed = ("query", "form_post", "fragment") if MODE == "vuln" else ("query",)
        if q.get("response_mode", "query") not in allowed:
            return self._send(400, UNSUPPORTED)
        own = "https://" + self.headers.get("Host", "")
        if q.get("redirect_uri", "").split("://", 1)[-1] != own.split("://", 1)[-1] + "/umbraco/oauth_complete":
            return self._send(400, "error:invalid_request\nerror_description:The specified 'redirect_uri' is not valid.\n")
        self._send(302, headers=login)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
