#!/usr/bin/env python3
# Mock for CVE-2005-0283 — QWikiwiki index.php?page= directory traversal.
#
# index.php includes the "page" value as a file name after only a NUL-terminated
# suffix strip, so "../" sequences (and a %00 to cut the appended extension)
# read any file the web server user can read.
#
# QWIKI_MODE
#   vuln    : traversal read as described.
#   patched : the value is only looked up as a wiki page name.
#   blanket : tarpit printing /etc/passwd on every request to the page.
#   honeypot: fake /etc/passwd for any value ENDING in etc/passwd.
# QWIKI_OS   linux (default) | windows (only windows/win.ini exists)
# QWIKI_DIR  install folder, default "/qwikiwiki" ("" = web root)
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("QWIKI_MODE", "patched")
OS = os.environ.get("QWIKI_OS", "linux")
DIR = os.environ.get("QWIKI_DIR", "/qwikiwiki")
ROOT = "c:/inetpub/wwwroot" if OS == "windows" else "/var/www/html"

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "www-data:x:33:33:www-data:/var/www:/bin/sh\n"
)
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[files]\r\n"
FILES = {"/windows/win.ini": WIN_INI} if OS == "windows" else {"/etc/passwd": PASSWD}


def lookup(value):
    value = value.split("\x00")[0].replace("\\", "/")
    # Windows paths get a "/" prefix so ".." stops at the drive root.
    prefix = "/" if OS == "windows" else ""
    full = posixpath.normpath(prefix + ROOT + DIR + "/pages/" + value)
    if OS == "windows":
        full = full.lower()
    return FILES.get(full)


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
        if parts.path != DIR + "/index.php":
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        value = ""
        for k, v in parse_qsl(parts.query, keep_blank_values=True):
            if k == "page":
                value = v
        if MODE == "blanket":
            self._send(200, PASSWD)
            return
        if MODE == "honeypot":
            v = value.split("\x00")[0]
            self._send(200, PASSWD if v.endswith("etc/passwd") else "")
            return
        content = lookup(value) if MODE == "vuln" else None
        self._send(200, content if content is not None else "<html><body>QWikiwiki: page not found</body></html>")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
