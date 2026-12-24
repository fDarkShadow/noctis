#!/usr/bin/env python3
"""NetAlertX authentication bypass mock.

NAX_MODE:
  vuln     /index.php runs cleanLog without a session
  patched  /index.php only shows the login page
  open     password protection disabled: util.php answers directly (nothing to bypass)
  echo     the login page only echoes the posted body (not a finding)
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("NAX_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    PAGE = "<html><head><title>NetAlert X | Log in</title></head><body class=\"login-page\">"

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode(errors="replace")
        path = urlsplit(self.path).path
        form = parse_qs(raw)
        name = form.get("settings", [""])[0]
        msg = ""
        if form.get("function", [""])[0] == "cleanLog":
            msg = "File <code>%s</code> is not allowed to be purged." % name
        if path == "/php/server/util.php":
            if MODE == "open":
                return self._send(200, msg)
            return self._send(302, "", headers={"Location": "/index.php"})
        if path != "/index.php":
            return self._send(404, "Not Found")
        if MODE in ("vuln", "open"):
            return self._send(200, msg + self.PAGE)
        if MODE == "echo":
            return self._send(200, self.PAGE + raw)
        self._send(200, self.PAGE)

    def do_GET(self):
        self._send(200, self.PAGE)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
