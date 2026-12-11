#!/usr/bin/env python3
# Mock for CVE-2009-4321 — Zen Cart extras/curltest.php: the url parameter is
# handed to cURL (file:// honoured) and the reply is printed.
#
# ZC4321_MODE
#   vuln    : file:// URLs are read from the canned filesystem.
#   patched : the script is gone (404).
#   blanket : prints /etc/passwd on every request (control must suppress it).
#   honeypot: fake /etc/passwd for any url ENDING in etc/passwd.
# ZC4321_OS   linux (default) | windows | windows-bootini
# ZC4321_DIR  install folder, default "/zencart"
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("ZC4321_MODE", "patched")
OS = os.environ.get("ZC4321_OS", "linux")
DIR = os.environ.get("ZC4321_DIR", "/zencart")
SCRIPT = DIR + "/extras/curltest.php"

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
    "multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS=\"Windows Server 2003\" /fastdetect\r\n"
)
if OS == "windows":
    FILES = {"/c:/windows/win.ini": WIN_INI}
elif OS == "windows-bootini":
    FILES = {"/c:/boot.ini": BOOT_INI}
else:
    FILES = {"/etc/passwd": PASSWD}


def fetch(url):
    if not url.lower().startswith("file://"):
        return ""
    p = posixpath.normpath("/" + url[7:].replace("\\", "/").lstrip("/"))
    if OS.startswith("windows"):
        p = p.lower()
    return FILES.get(p, "")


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
        if parts.path != SCRIPT or MODE not in ("vuln", "blanket", "honeypot"):
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        url = dict(parse_qsl(parts.query, keep_blank_values=True)).get("url", "")
        if MODE == "blanket":
            self._send(200, PASSWD)
        elif MODE == "honeypot":
            self._send(200, PASSWD if url.endswith("etc/passwd") else "")
        else:
            self._send(200, fetch(url))

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
