#!/usr/bin/env python3
# Mock for CVE-2009-3660 — eFront libraries/database.php path file inclusion.
#
# The real libraries/database.php does
#     include($path.'adodb/adodb.inc.php');
# with path taken from the request (register_globals) and unchecked. On
# PHP < 5.3.4 (magic_quotes_gpc off) a NUL byte cuts the path before
# "adodb/adodb.inc.php", so an absolute path reaches any readable file; include()
# prints a file with no PHP tags as-is. When the file does not exist nothing is
# included and only the page around it is sent.
#
# EFRONT3660_MODE
#   vuln    : the code above on PHP < 5.3.4 (NUL byte cuts the path).
#   patched : the same code on PHP >= 5.3.4 — a path holding a NUL byte is
#             rejected, so nothing is included (the "adodb/adodb.inc.php" suffix stays
#             and the system files have none).
#   blanket : a tarpit that prints /etc/passwd on every libraries/database.php request —
#             the feed's absent-file control must keep it from being reported.
#   honeypot: serves a fake /etc/passwd for any "path" ENDING in etc/passwd
#             (whatever the directories before it) — the control path, which
#             ends with the same file, must keep it from being reported.
# EFRONT3660_OS
#   linux (default) : /etc/passwd exists.
#   windows         : only c:/windows/win.ini exists.
#   windows-bootini : only c:/boot.ini exists — the feed's boot.ini fallback.
# EFRONT3660_DIR
#   path of the eFront folder, default "/efront"; every other path answers 404.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("EFRONT3660_MODE", "patched")
OS = os.environ.get("EFRONT3660_OS", "linux")
DIR = os.environ.get("EFRONT3660_DIR", "/efront")
SCRIPT = DIR + "/libraries/database.php"
if OS.startswith("windows"):
    APP_DIR = "c:/inetpub/wwwroot" + DIR + "/libraries"
else:
    APP_DIR = "/var/www/html" + DIR + "/libraries"

# Benign canned system files (no real secret; root's field is the shadow "x").
PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "www-data:x:33:33:www-data:/var/www:/bin/sh\n"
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
    "default=multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS\r\n"
    "[operating systems]\r\n"
    "multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS=\"Windows Server 2003\" /fastdetect\r\n"
)
if OS == "windows":
    FILES = {"c:/windows/win.ini": WIN_INI}
elif OS == "windows-bootini":
    FILES = {"c:/boot.ini": BOOT_INI}
else:
    FILES = {"/etc/passwd": PASSWD}
PHP_ONLY = {APP_DIR.lower() + "/adodb/adodb.inc.php": ""}

PAGE_HEAD = (
    "<html>\n<head><title>eFront</title>\n"
    "<link rel=\"stylesheet\" href=\"style.css\" type=\"text/css\"></head>\n"
    "<body>\n<div id=\"pm\">"
)
PAGE_TAIL = "</div>\n<form method=\"post\" action=\"index.php\">" \
            "<input type=\"text\" name=\"msg\"><input type=\"submit\" value=\"Send\"></form>\n" \
            "</body>\n</html>\n"


def lookup(filename):
    """file_exists() + include() of filename, relative to the eFront folder.
    Returns the printed content ("" for a PHP-only file) or None."""
    p = filename.replace("\\", "/")
    if OS.startswith("windows"):
        low = p.lower()
        if low.startswith("c:"):
            full = low[2:]
        elif low.startswith("/"):
            full = low
        else:
            full = APP_DIR[2:].lower() + "/" + low
        key = "c:" + posixpath.normpath("/" + full.lstrip("/"))
    else:
        if not p.startswith("/"):
            p = APP_DIR + "/" + p
        key = posixpath.normpath("/" + p.lstrip("/"))
    if key.lower() in PHP_ONLY:
        return PHP_ONLY[key.lower()]
    return FILES.get(key)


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
        with_ = "./"
        for k, v in parse_qsl(parts.query, keep_blank_values=True):
            if k == "path":
                with_ = v
        if MODE == "blanket":
            self._send(200, PAGE_HEAD + PASSWD + PAGE_TAIL)
            return
        if MODE == "honeypot":
            body = PASSWD if with_.split("\0")[0].endswith("etc/passwd") else ""
            self._send(200, PAGE_HEAD + body + PAGE_TAIL)
            return
        filename = with_ + "adodb/adodb.inc.php"
        if "\0" in filename:
            if MODE == "vuln":
                # PHP < 5.3.4: the C string ends at the NUL byte.
                filename = filename.split("\0")[0]
            else:
                # PHP >= 5.3.4: a path with a NUL byte never exists.
                filename = None
        content = lookup(filename) if filename else None
        self._send(200, PAGE_HEAD + (content or "") + PAGE_TAIL)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
