#!/usr/bin/env python3
"""Zyxel NWA1100-N formSysCmd (CVE-2024-8234). Nothing is executed: only the echo-to-file and rm forms
the test sends are emulated, in memory.

NWA_MODE: vuln / patched (login required) / reflect (every path returns the last request body).
"""
import os
import re
from urllib.parse import parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("NWA_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=(), head=False):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if not head:
            self.wfile.write(data)

    files = {}
    last = ""

    def do_GET(self):
        if MODE == "reflect" and Handler.last:
            return self._send(200, Handler.last)
        if self.path in Handler.files:
            return self._send(200, Handler.files[self.path], "text/css")
        self._send(404, "<html><head><title>Document Error: Not Found</title></head></html>\n")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if MODE == "reflect":
            Handler.last = raw
            return self._send(200, raw)
        if self.path != "/goform/formSysCmd" or MODE != "vuln":
            return self._send(302, "", headers=(("Location", "/login.asp"),))
        cmd = parse_qs(raw).get("sysCmd", [""])[0]
        m = re.fullmatch(r"`echo NOC''TIS(\d+)>/var/webpages/(noctis\d+\.css)`", cmd)
        if m:
            Handler.files["/" + m[2]] = "NOCTIS%s\n" % m[1]
        m = re.fullmatch(r"`rm /var/webpages/(noctis\d+\.css)`", cmd)
        if m:
            Handler.files.pop("/" + m[1], None)
        self._send(302, "", headers=(("Location", "/syscmd.asp"),))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
