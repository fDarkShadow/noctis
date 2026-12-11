#!/usr/bin/env python3
# Mock for CVE-2000-0920 — Boa web server directory traversal via encoded "..".
#
# BOA_MODE
#   vuln    : percent-decodes the request path, then resolves ../ against the
#             document root, so /%2e%2e/%2e%2e/etc/passwd returns the file.
#   patched : rejects any path that still contains "..", encoded or not (404).
#   blanket : returns the same file content for every request.
#   honeypot: fake win.ini / passwd for any path ENDING in win.ini / passwd.
# BOA_OS windows serves C:\windows\win.ini instead of /etc/passwd.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("BOA_MODE", "patched")
OS = os.environ.get("BOA_OS", "unix")
DOCROOT = "/var/www"

WININI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n"
PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/bin/sh\n"
)
if OS == "windows":
    FILES = {"/windows/win.ini": WININI, "/winnt/win.ini": WININI}
    BLANKET, TAIL = WININI, "win.ini"
else:
    FILES = {"/etc/passwd": PASSWD}
    BLANKET, TAIL = PASSWD, "passwd"


class Handler(BaseHTTPRequestHandler):
    server_version = "Boa/0.94.13"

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
        raw = self.path.split("?", 1)[0]
        content = None
        if MODE == "vuln":
            # decode first, then resolve against the docroot; ".." above "/" clamps at "/"
            decoded = unquote(raw)
            content = FILES.get(posixpath.normpath(posixpath.join(DOCROOT, decoded.lstrip("/"))))
        elif MODE == "blanket":
            content = BLANKET
        elif MODE == "honeypot" and unquote(raw).endswith(TAIL):
            content = BLANKET
        if content is None:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
        else:
            self._send(200, content, "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
