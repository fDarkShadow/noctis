#!/usr/bin/env python3
# Mock for Sonarr CVE-2026-30976: path traversal on Windows through /content/.
# SONARR_MODE: vuln (4.0.16) | patched (4.0.17: "..\\" paths answer 404) | blanket
# (every path returns win.ini). SONARR_OS: windows (default) | linux (backslash is an
# ordinary file name character, so nothing escapes). SONARR_URL_BASE: e.g. /sonarr.
import ntpath
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("SONARR_MODE", "patched")
OS_KIND = os.environ.get("SONARR_OS", "windows")
BASE = os.environ.get("SONARR_URL_BASE", "")
UI = "c:\\programdata\\sonarr\\bin\\ui"
INVALID = re.compile(r"([/\\]|%2f|%5c)\.\.|\.\.([/\\]|%2f|%5c)", re.I)
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n"
LOGIN = "<!DOCTYPE html><html><head><title>Login - Sonarr</title></head><body>Sonarr</body></html>"


class Handler(BaseHTTPRequestHandler):
    server_version = "Kestrel"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = unquote(self.path.split("?", 1)[0])
        if MODE == "blanket":
            self._send(200, LOGIN if path.endswith("/login") else WIN_INI, "text/plain")
            return
        if BASE:
            if not path.startswith(BASE):
                self._send(404, "")
                return
            path = path[len(BASE):]
        if path == "/login":
            self._send(200, LOGIN)
            return
        if path.lower().startswith("/content/"):
            if MODE == "patched" and INVALID.search(path):
                self._send(404, "")
                return
            if OS_KIND == "windows":
                target = ntpath.normpath(UI + path.replace("/", "\\")).lower()
                if target == "c:\\windows\\win.ini":
                    self._send(200, WIN_INI, "application/octet-stream")
                    return
        self._send(404, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
