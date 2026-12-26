#!/usr/bin/env python3
"""Sunshine web UI mock for CVE-2024-31220.

SUNSHINE_MODE: vuln (no password set yet), configured (vulnerable, login set), windows (vulnerable on Windows),
remote (vulnerable, pages refused with 403 to this address), patched (400 outside node_modules), catchall (every /node_modules/ path returns passwd), other (not Sunshine).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("SUNSHINE_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
WIN_INI = "; for 16-bit app support\n[fonts]\n[extensions]\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = self.path
        if path == "/images/logo-sunshine-45.png" and MODE != "other":
            return self._send(200, "PNG", "image/png")
        if path == "/":
            if MODE == "remote":
                return self._send(403, "")
            if MODE == "other":
                return self._send(401, "", headers=[("WWW-Authenticate", 'Basic realm="Router"')])
            if MODE in ("configured", "windows"):
                return self._send(401, "", headers=[("WWW-Authenticate", 'Basic realm="Sunshine Gamestream Host", charset="UTF-8"')])
            return self._send(307, "", headers=[("Location", "/welcome")])
        if not path.startswith("/node_modules/"):
            return self._send(404, "")
        if MODE == "catchall":
            return self._send(200, PASSWD)
        if MODE == "patched":
            return self._send(400, "Bad Request")
        traversal = path.startswith("/node_modules/../../../")
        if traversal and MODE == "windows" and path.endswith("/Windows/win.ini"):
            return self._send(200, WIN_INI)
        if traversal and MODE != "windows" and path.endswith("/etc/passwd"):
            return self._send(200, PASSWD)
        self._send(200, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
