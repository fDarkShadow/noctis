#!/usr/bin/env python3
# Mock for CVE-2001-1204 — PHP Rocket Add-in for FrontPage page parameter traversal.
# Reconstructed from the NVD description (no vendor source is public): the
# front page of /phprocketaddin/ reads the file named by "page" with no
# check; a ../ sequence leaves the add-in folder.
#
# ROCKET_MODE
#   vuln    : the file is read and printed.
#   patched : "../" and path separators are rejected (page not found).
#   blanket : prints /etc/passwd on every request of the add-in path.
#   honeypot: prints a fake /etc/passwd for any page ENDING in etc/passwd.
# ROCKET_OS
#   linux (default) | windows (only windows/win.ini) | windows-bootini (only boot.ini)
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("ROCKET_MODE", "patched")
OS = os.environ.get("ROCKET_OS", "linux")
BASE = "/var/www/html/phprocketaddin" if OS == "linux" else "c:/inetpub/wwwroot/phprocketaddin"

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "www-data:x:33:33:www-data:/var/www:/bin/sh\n"
)
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[files]\r\n"
BOOT_INI = "[boot loader]\r\ntimeout=30\r\n[operating systems]\r\n"
if OS == "windows":
    FILES = {"c:/windows/win.ini": WIN_INI}
elif OS == "windows-bootini":
    FILES = {"c:/boot.ini": BOOT_INI}
else:
    FILES = {"/etc/passwd": PASSWD}
HEAD = "<html><head><title>PHP Rocket Add-in</title></head><body>\n"
TAIL = "\n</body></html>\n"


def read(page):
    p = page.replace("\\", "/")
    if OS == "linux":
        key = posixpath.normpath(BASE + "/" + p)
    else:
        key = "c:" + posixpath.normpath("/" + (BASE[2:] + "/" + p).lstrip("/")).lower()
    return FILES.get(key)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path not in ("/phprocketaddin/", "/phprocketaddin/index.php"):
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        page = dict(parse_qsl(u.query, keep_blank_values=True)).get("page", "")
        if MODE == "blanket":
            self._send(200, HEAD + PASSWD + TAIL)
            return
        if MODE == "honeypot":
            self._send(200, HEAD + (PASSWD if page.endswith("etc/passwd") else "") + TAIL)
            return
        if MODE == "patched" and ("../" in page or "..\\" in page or "/" in page):
            self._send(200, HEAD + "Page not found" + TAIL)
            return
        self._send(200, HEAD + (read(page) or "Page not found") + TAIL)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
