#!/usr/bin/env python3
# Mock for CVE-2013-7448 — DidiWiki /api/page/get?page= path traversal.
#
# DIDI_MODE
#   vuln     : the page value is resolved against a wiki folder without confinement;
#              etc/passwd and windows/win.ini answer with a file; any other name → 404.
#   patched  : any ".." in page is rejected (404).
#   blanket  : prints a passwd look-alike for every /api/page/get request.
#   honeypot : prints a passwd look-alike for any page ENDING in passwd.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("DIDI_MODE", "patched")

PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
WININI = "; for 16-bit app support\n[fonts]\n[extensions]\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path != "/api/page/get":
            self._send(404, "Not found")
            return
        page = dict(parse_qsl(parts.query, keep_blank_values=True)).get("page", "")
        if MODE == "blanket":
            self._send(200, PASSWD)
        elif MODE == "honeypot":
            self._send(200 if page.endswith("passwd") else 404, PASSWD if page.endswith("passwd") else "Not found")
        elif MODE == "vuln":
            target = posixpath.normpath("/" + page)
            if target == "/etc/passwd":
                self._send(200, PASSWD)
            elif target == "/windows/win.ini":
                self._send(200, WININI)
            else:
                self._send(404, "Not found")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
