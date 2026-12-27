#!/usr/bin/env python3
"""Mock of the keycloak-connector-server silent login page (CVE-2024-53843).

KCC_MODE: vuln (2.5.1, silent-token written raw into the script), patched (2.5.3+, token not written),
reflect_all (another server echoing the query string).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("KCC_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        u = urlsplit(self.path)
        q = parse_qs(u.query)
        if MODE == "reflect_all":
            self._send(200, f"<html><body>{unquote(self.path)}</body></html>")
            return
        if u.path != "/auth/callback" or "silent" not in q or "silent-token" not in q:
            self._send(400, "Bad request")
            return
        token = f'"{q["silent-token"][0]}", ' if MODE == "vuln" else ""
        self._send(200, '<!doctype html><html lang="en"><body><h3>Silent Login Response</h3>'
                        '<script>(() => {})("{\\"event\\":\\"LOGIN_ERROR\\"}", '
                        + token + '"{}", "kcc", false, undefined, false);</script></body></html>')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
