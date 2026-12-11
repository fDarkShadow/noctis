#!/usr/bin/env python3
# Mock for CVE-2015-3897 — Bonita BPM Portal < 6.5.3 portal/themeResource traversal
# (reconstructed from the advisory and the OpenVAS check: "theme" is checked only for the
# "portal/" prefix and "location" is read relative to it, so enough "../" reaches /etc/passwd).
#
# BONITA_MODE
#   vuln     : traversal reads the file named by location.
#   patched  : themeResource rejects any ".." in theme (404).
#   blanket  : prints a passwd file for every request — the control must keep it clean.
# BONITA_DIR   deployment folder, default "/bonita" ("" = web root); other paths answer 404.
# BONITA_OS    "linux" (default) or "windows" — which file set the host exposes.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("BONITA_MODE", "patched")
DIR = os.environ.get("BONITA_DIR", "/bonita")
OS = os.environ.get("BONITA_OS", "linux")
SCRIPT = DIR + "/portal/themeResource"

PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
WININI = "; for 16-bit app support\n[fonts]\n[extensions]\n[mci extensions]\n[files]\n"
FILES = {"etc/passwd": PASSWD} if OS == "linux" else {"windows/win.ini": WININI}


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
        if parts.path != SCRIPT:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        q = dict(parse_qsl(parts.query, keep_blank_values=True))
        theme, loc = q.get("theme", ""), q.get("location", "")
        if MODE == "blanket":
            self._send(200, PASSWD)
            return
        if MODE != "vuln" or not theme.startswith("portal/"):
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        self._send(200 if loc in FILES else 404, FILES.get(loc, "Not found"))

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
