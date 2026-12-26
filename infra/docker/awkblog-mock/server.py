#!/usr/bin/env python3
"""awkblog mock (CVE-2024-36360): only /oauth-callback and the x-awkblog-version header.

AWKBLOG_MODE:
  vuln      the "code" parameter reaches a shell; only the arithmetic comparison of the test is evaluated
  patched   v0.0.2: any code outside [a-zA-Z0-9_ -] raises a 500
  catchall  another application: the same 400 text whatever the request, no awkblog header
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("AWKBLOG_MODE", "patched")
PAYLOAD = re.compile(r"x';test \$\(\((\d+)\*(\d+)\)\) -eq (\d+) #")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        if MODE != "catchall":
            self.send_header("x-awkblog-version", "0.0.1" if MODE == "vuln" else "0.0.2")
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "catchall":
            return self._send(400, "access token is not found")
        if url.path != "/oauth-callback":
            return self._send(404, "")
        query = parse_qs(url.query)
        code = query.get("code", [""])[0]
        state = query.get("state", [""])[0]
        if not code:
            return self._send(400, "failed to login")
        if not state or "state=" + state not in self.headers.get("Cookie", ""):
            return self._send(400, "invalid state")
        if re.fullmatch(r"[a-zA-Z0-9_ -]+", code):
            return self._send(400, "access token is not found")
        match = PAYLOAD.fullmatch(code)
        if MODE == "vuln" and match:
            a, b, expected = map(int, match.groups())
            if a * b == expected:
                return self._send(400, "access token is not found")
        self._send(500, "An error has occured.")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
