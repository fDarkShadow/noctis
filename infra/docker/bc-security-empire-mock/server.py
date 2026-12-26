#!/usr/bin/env python3
"""BC Security Empire REST API mock (CVE-2024-6127).

vuln: 5.9.2, default account. patched: 5.9.3, default account. changed: 5.9.2, password changed.
other: another API that hands out a token to the same form but has no Empire version."""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("EMPIRE_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", extra=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _form(self):
        n = int(self.headers.get("Content-Length") or 0)
        return parse_qs(self.rfile.read(n).decode("utf-8", "replace"), keep_blank_values=True)

    def _route(self):
        parts = urlsplit(self.path)
        if not parts.path.startswith(PREFIX):
            return None, {}
        return parts.path[len(PREFIX):] or "/", parse_qs(parts.query, keep_blank_values=True)

    def do_POST(self):
        path, _ = self._route()
        form = self._form()
        if path != "/token":
            return self._send(404, '{"detail":"Not Found"}', "application/json")
        ok = form.get("username") == ["empireadmin"] and form.get("password") == ["password123"]
        if ok and MODE != "changed":
            return self._send(200, '{"access_token":"eyJh.eyJz.c2ln","token_type":"bearer"}', "application/json")
        return self._send(401, '{"detail":"Incorrect username or password"}', "application/json")

    def do_GET(self):
        path, _ = self._route()
        if path != "/api/v2/meta/version" or MODE == "other":
            return self._send(404, '{"detail":"Not Found"}', "application/json")
        if self.headers.get("Authorization") != "Bearer eyJh.eyJz.c2ln":
            return self._send(401, '{"detail":"Not authenticated"}', "application/json")
        return self._send(200, '{"version":"%s"}' % ("5.9.3" if MODE == "patched" else "5.9.2"), "application/json")



if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
