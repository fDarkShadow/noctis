#!/usr/bin/env python3
# Mock for the MiniWebSvr overlong-dot directory traversal.
#
# MINIWEB_MODE
#   vuln    : after its own root check, rewrites "%c0." to "." and treats the
#             "c0.." segments of the overlong path as "..", so the traversal
#             path returns the file.
#   patched : rejects any path containing "c0." (404).
#   blanket : returns the same file content for every request.
#   honeypot: fake passwd / win.ini / boot.ini for any path ENDING in the file name.
# MINIWEB_OS windows serves windows/win.ini and boot.ini instead of /etc/passwd.
# MINIWEB_SERVER overrides the Server header (default "MiniWebSvr/0.0.10").
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("MINIWEB_MODE", "patched")
OS = os.environ.get("MINIWEB_OS", "unix")
SERVER = os.environ.get("MINIWEB_SERVER", "MiniWebSvr/0.0.10")
DOCROOT = "/var/www"

WININI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n"
BOOTINI = "[boot loader]\r\ntimeout=30\r\ndefault=multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS\r\n"
PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/bin/sh\n"
)
if OS == "windows":
    FILES = {"/windows/win.ini": WININI, "/boot.ini": BOOTINI}
    BLANKET = WININI
else:
    FILES = {"/etc/passwd": PASSWD}
    BLANKET = PASSWD
TAILS = {"passwd": PASSWD, "win.ini": WININI, "boot.ini": BOOTINI}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        return SERVER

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
            # "%c0." -> "."; the leftover "c0.." segments act as ".."
            decoded = raw.replace("%c0.", ".").replace("c0..", "..")
            content = FILES.get(posixpath.normpath(posixpath.join(DOCROOT, decoded.lstrip("/"))))
        elif MODE == "blanket":
            content = BLANKET
        elif MODE == "honeypot":
            for tail, fake in TAILS.items():
                if raw.endswith(tail):
                    content = fake
        if content is None:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
        else:
            self._send(200, content, "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
