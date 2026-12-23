#!/usr/bin/env python3
"""AxxonSoft Axxon One web client and login API (CVE-2026-121022).

MODE: vuln | patched. VARIANT: "" | fixed_default (3.x with the default password) | other
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("AXXON_MODE", "patched") == "vuln"
VARIANT = os.environ.get("AXXON_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ctype="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/":
            title = "Another Web" if VARIANT == "other" else "AxxonOne Web"
            return self._send(200, f"<!doctype html><html><head><title>{title}</title></head><body><div id=\"app\"></div></body></html>")
        if self.path == "/product/version" and self.headers.get("Authorization") == "Bearer noctis-mock-token":
            ver = "3.0.0.46" if VARIANT == "fixed_default" else "2.0.14.79"
            return self._send(200, '{"version":"%s"}' % ver, "application/json")
        if self.path == "/v1/authentication/close_session":
            return self._send(200, "{}", "application/json")
        self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode(errors="replace")
        if self.path != "/v1/authentication/authenticate_ex2":
            return self._send(404, "Not found")
        default = '"user_name":"root"' in body and '"password":"root"' in body
        if default and (VULN or VARIANT == "fixed_default"):
            return self._send(200, '{"token_name":"auth_token","token_value":"noctis-mock-token","error_code":"AUTHENTICATE_CODE_OK"}', "application/json")
        self._send(200, '{"error_code":"AUTHENTICATE_CODE_WRONG_CREDENTIALS"}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
