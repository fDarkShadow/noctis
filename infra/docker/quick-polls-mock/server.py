#!/usr/bin/env python3
# Mock for CVE-2011-1099 — Quick Polls < 1.0.2, index.php?fct=preview&p=<path>.
#
# QPOLLS_MODE
#   vuln    : the p parameter is used as given (".." not stripped, cut at the
#             first NUL) — an existing file is printed.
#   patched : p is reduced to a file name inside the poll directory — traversal
#             reads nothing.
#   blanket : tarpit printing /etc/passwd on every preview request — the feed's
#             absent-file control must keep it from being reported.
# QPOLLS_OS : linux (default) | windows (win.ini only) | windows-bootini (boot.ini only)
# QPOLLS_DIR: install path, default "/quickpoll" (other paths answer 404).
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("QPOLLS_MODE", "patched")
OS = os.environ.get("QPOLLS_OS", "linux")
DIR = os.environ.get("QPOLLS_DIR", "/quickpoll")

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "www-data:x:33:33:www-data:/var/www:/bin/sh\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/bin/sh\n"
)
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n[Mail]\r\nMAPI=1\r\n"
BOOT_INI = (
    "[boot loader]\r\ntimeout=30\r\n"
    "default=multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS\r\n[operating systems]\r\n"
)
if OS == "windows":
    FILES = {"/windows/win.ini": WIN_INI}
elif OS == "windows-bootini":
    FILES = {"/boot.ini": BOOT_INI}
else:
    FILES = {"/etc/passwd": PASSWD}

PAGE = "<html><body><h1>Quick Polls</h1><p>Poll preview</p></body></html>"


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
        q = dict(parse_qsl(parts.query, keep_blank_values=True))
        if q.get("fct") != "preview":
            self._send(200, PAGE)
            return
        if MODE == "blanket":
            self._send(200, PASSWD)
            return
        p = q.get("p", "")
        if MODE == "vuln":
            p = p.split("\0", 1)[0]  # PHP < 5.3.4 C-string truncation
            content = FILES.get(posixpath.normpath("/" + p.replace("\\", "/")))
        else:
            content = None
        self._send(200, content if content is not None else PAGE)

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
