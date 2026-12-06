#!/usr/bin/env python3
# Mock for the PHP/FI 2.0 mylog.html / mlog.html example pages
# (CVE-1999-0068 / CVE-1999-0346).
#
# Both pages end with   <?include "$screen">   — PHP/FI includes the file named
# by the "screen" query parameter with no check and prints it inside the page
# (a file with no PHP/FI tags comes out as-is). A missing file makes PHP/FI
# print an "Unable to open" error in the page instead.
#
# PHPFI_MODE
#   vuln    : the include above.
#   patched : the advisory's fix, ereg_replace("/","",$screen) before the
#             include — an absolute or ../ path loses its slashes, so only a
#             file in the page's own folder can be included.
#   blanket : a tarpit that prints /etc/passwd on every request for the page —
#             the feed's absent-file control must keep it from being reported.
#   honeypot: prints a fake /etc/passwd for any screen ENDING in etc/passwd
#             (whatever the directories before it) — the control path, which
#             ends with the same file, must keep it from being reported.
# PHPFI_OS
#   linux (default) : /etc/passwd exists.
#   windows         : only c:/windows/win.ini exists.
#   winnt           : only c:/winnt/win.ini exists (NT 4 / 2000).
#   windows-bootini : only c:/boot.ini exists.
# PHPFI_PATH
#   path of the page, default "/php/mylog.html"; every other path answers 404.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("PHPFI_MODE", "patched")
OS = os.environ.get("PHPFI_OS", "linux")
PAGE = os.environ.get("PHPFI_PATH", "/php/mylog.html")
PAGE_DIR = posixpath.dirname(PAGE)

# Benign canned system files (no real secret; root's field is the shadow "x").
PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "www:x:80:80:WWW server:/home/www:/bin/false\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/bin/sh\n"
)
WIN_INI = (
    "; for 16-bit app support\r\n"
    "[fonts]\r\n"
    "[extensions]\r\n"
    "[mci extensions]\r\n"
    "[files]\r\n"
    "[Mail]\r\n"
    "MAPI=1\r\n"
)
BOOT_INI = (
    "[boot loader]\r\n"
    "timeout=30\r\n"
    "default=multi(0)disk(0)rdisk(0)partition(1)\\WINNT\r\n"
    "[operating systems]\r\n"
    "multi(0)disk(0)rdisk(0)partition(1)\\WINNT=\"Windows NT Server 4.0\"\r\n"
)
# The log screen the page normally includes, from its own folder.
LOG_SCREEN = "<table><tr><td>Last 10 accesses</td></tr></table>\n"

if OS == "windows":
    FILES = {"/windows/win.ini": WIN_INI}
elif OS == "winnt":
    FILES = {"/winnt/win.ini": WIN_INI}
elif OS == "windows-bootini":
    FILES = {"/boot.ini": BOOT_INI}
else:
    FILES = {"/etc/passwd": PASSWD}
FILES[posixpath.normpath(PAGE_DIR + "/logscreen.html")] = LOG_SCREEN

HEAD = (
    "<html><head><title>PHP/FI Access Log</title></head>\n"
    "<body bgcolor=\"#ffffff\">\n<h1>Access Log</h1>\n"
)
TAIL = "<hr>\n<i>PHP/FI Version 2.0b12</i>\n</body></html>\n"


def include(screen):
    """PHP/FI include of screen, relative to the page's folder."""
    p = screen.replace("\\", "/")
    if not p.startswith("/"):
        p = PAGE_DIR + "/" + p
    key = posixpath.normpath("/" + p.lstrip("/"))
    if OS != "linux":
        key = key.lower()
    if key in FILES:
        return FILES[key]
    return "<b>Unable to open</b> %s<br>\n" % screen.replace("<", "&lt;")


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
        if parts.path != PAGE:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        screen = "logscreen.html"
        for k, v in parse_qsl(parts.query, keep_blank_values=True):
            if k == "screen":
                screen = v
        if MODE == "blanket":
            body = PASSWD
        elif MODE == "honeypot":
            body = PASSWD if screen.endswith("etc/passwd") else include(screen)
        elif MODE == "vuln":
            body = include(screen)
        else:
            body = include(screen.replace("/", ""))
        self._send(200, HEAD + body + TAIL)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
