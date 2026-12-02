#!/usr/bin/env python3
"""Mock for the Zyxel NAS `/cmd,/ck6fup6/` favicon.ico authentication bypass
(CVE-2023-4473 / CVE-2023-4474).

Both modes redirect an anonymous caller of a `/cmd,/ck6fup6/...` handler to the
login page (302), like the real NAS web server. VULN_MODE reproduces the flawed
authentication filter that exempts any URL ending in `favicon.ico`: the handler
then runs without a session and answers `{"errorMsg": "OK"}`. The patched filter
no longer exempts the suffix, so the suffixed URL also gets the 302. The mock
never acts on any parameter.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse

from mocklib import serve

VULN_MODE = os.environ.get("ZYXEL_NAS_MODE", "patched") == "vuln"

LOGIN = "/r51263,/desktop,/login.html"
HANDLER_PREFIX = "/cmd,/ck6fup6/"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _redirect_login(self):
        body = (
            "<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n<html><head>"
            "<title>302 Found</title></head><body><h1>Found</h1><p>The document "
            f"has moved <a href=\"{LOGIN}\">here</a>.</p></body></html>\n"
        )
        self._send(302, body, extra={"Location": LOGIN})

    def do_GET(self):
        path = urlparse(self.path).path
        if path.startswith(HANDLER_PREFIX):
            # Flawed filter: URLs ending in favicon.ico skip the session check.
            if VULN_MODE and path.endswith("favicon.ico"):
                self._send(200, '{"errorMsg": "OK"}', ct="application/json")
            else:
                self._redirect_login()
        elif path in ("/", "/index.html"):
            self._redirect_login()
        elif path == LOGIN:
            self._send(200, "<html><head><title>NAS326</title></head>"
                            "<body><form id=\"login\"></form></body></html>")
        else:
            self._send(404, "Not found", ct="text/plain")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
