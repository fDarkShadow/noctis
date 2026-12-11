#!/usr/bin/env python3
# Mock for CVE-2001-1019 — sglMerchant view_item HTML_FILE directory traversal.
#
# SGL_MODE
#   vuln     : <SGL_DIR>/view_item?HTML_FILE=<path> opens the file; the value is cut at a
#              NUL byte and ../ is resolved against the HTML root (clamped at "/").
#   patched  : any HTML_FILE containing ".." is rejected (default).
#   blanket  : view_item returns the same file content for every request.
#   honeypot : fake win.ini / passwd for any HTML_FILE ENDING in win.ini / passwd.
# SGL_DIR install dir (default /cgi-local; "" serves the web root).
# SGL_OS=windows serves C:\windows\win.ini instead of /etc/passwd.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs, unquote

from mocklib import serve

MODE = os.environ.get("SGL_MODE", "patched")
BASE = os.environ.get("SGL_DIR", "/cgi-local")
OS = os.environ.get("SGL_OS", "unix")
HTMLROOT = "/var/www/html"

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
    server_version = "Apache/1.3.20"
    sys_version = ""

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
        u = urlsplit(self.path)
        if u.path != BASE + "/view_item":
            return self._send(404, "<html><body><h1>Not Found</h1></body></html>")
        val = unquote(parse_qs(u.query, keep_blank_values=True).get("HTML_FILE", [""])[0])
        val = val.split("\x00", 1)[0]
        content = None
        if MODE == "vuln":
            content = FILES.get(posixpath.normpath(posixpath.join(HTMLROOT, val.lstrip("/"))))
        elif MODE == "blanket":
            content = BLANKET
        elif MODE == "honeypot" and val.endswith(TAIL):
            content = BLANKET
        if content is None:
            self._send(404, "<html><body>File not found</body></html>")
        else:
            self._send(200, content, "text/plain")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
