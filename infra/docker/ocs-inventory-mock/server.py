#!/usr/bin/env python3
# Mock for CVE-2009-2166 — OCS Inventory NG < 1.02.1 ocsreports/cvs.php
# (reconstructed from the advisory: the log parameter names the file returned,
# with no restriction to the log folder; a missing file gives an empty 200).
#
# OCS_MODE
#   vuln    : serves the file named by log.
#   patched : 1.02.1 — the parameter is restricted, an empty page comes back.
#   blanket : a tarpit that prints /etc/passwd on every request — the feed's
#             absent-directory control must keep it from being reported.
#   honeypot: serves /etc/passwd for any path ENDING in etc/passwd.
# OCS_OS
#   linux (default) : /etc/passwd exists.
#   windows         : only /windows/win.ini exists.
# OCS_DIR
#   report folder, default "/ocsreports" ("" for the web root); other paths 404.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("OCS_MODE", "patched")
OS = os.environ.get("OCS_OS", "linux")
DIR = os.environ.get("OCS_DIR", "/ocsreports")
SCRIPT = DIR + "/cvs.php"

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "www-data:x:33:33:www-data:/var/www:/bin/sh\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/bin/sh\n"
)
WININI = "; for 16-bit app support\n[fonts]\n[extensions]\n[mci extensions]\n[files]\n"
FILES = {"/windows/win.ini": WININI} if OS == "windows" else {"/etc/passwd": PASSWD}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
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
        name = ""
        for k, v in parse_qsl(parts.query, keep_blank_values=True):
            if k == "log":
                name = v
        if MODE == "blanket":
            self._send(200, PASSWD)
            return
        if MODE == "honeypot":
            self._send(200, PASSWD if name.endswith("etc/passwd") else "")
            return
        if MODE != "vuln":
            self._send(200, "")
            return
        self._send(200, FILES.get(name, ""))

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
