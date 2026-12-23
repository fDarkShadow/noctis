#!/usr/bin/env python3
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote

from mocklib import serve

MODE = os.environ.get("AUTOBANGUMI_MODE", "patched")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace")

    def do_GET(self):
        title = "Other" if MODE == "other" else "AutoBangumi"
        self._send(200, "<!DOCTYPE html><html><head><title>%s</title></head><body></body></html>" % title)

    def do_POST(self):
        form = parse_qs(self._body())
        if self.path != "/api/v1/auth/login":
            return self._send(404, '{"detail":"Not Found"}', "application/json")
        default = form.get("username") == ["admin"] and form.get("password") == ["adminadmin"]
        # "patched": the administrator changed the password. "other": a lookalike that
        # accepts the same pair under another product name.
        if default and MODE in ("vuln", "other"):
            return self._send(200, '{"access_token":"noctis.mock.token","token_type":"bearer"}',
                              "application/json")
        self._send(401, '{"msg_en":"Incorrect password"}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
