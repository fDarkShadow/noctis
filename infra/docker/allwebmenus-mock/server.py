#!/usr/bin/env python3
# Mock for CVE-2011-3981 — WordPress AllWebMenus plugin 1.1.3 actions.php.
#
# The plugin's actions.php includes a path built from the POST parameter
# "abspath" with no check (RFI / LFI). Modelled as
#     include($_POST['abspath'] . 'wp-load.php');
# On PHP < 5.3.4 (magic_quotes_gpc off) a NUL byte cuts the suffix, so any
# readable file is printed (a file with no PHP tags is echoed as-is).
#
# ALLWEBMENUS_MODE
#   vuln    : the code above on PHP < 5.3.4 (NUL byte cuts the path).
#   patched : the same code on PHP >= 5.3.4 — a path with a NUL byte never
#             exists, so nothing is included.
#   blanket : prints /etc/passwd on every request to the plugin — the feed's
#             absent-file control must keep it from being reported.
#   honeypot: fake /etc/passwd for any abspath ENDING in etc/passwd.
# ALLWEBMENUS_OS
#   linux (default) | windows (c:/windows/win.ini) | windows-bootini (c:/boot.ini)
# ALLWEBMENUS_DIR
#   WordPress folder, default "" (web root); other paths answer 404.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl

from mocklib import serve

MODE = os.environ.get("ALLWEBMENUS_MODE", "patched")
OS = os.environ.get("ALLWEBMENUS_OS", "linux")
DIR = os.environ.get("ALLWEBMENUS_DIR", "")
SCRIPT = DIR + "/wp-content/plugins/allwebmenus-wordpress-menu-plugin/actions.php"

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "www-data:x:33:33:www-data:/var/www:/bin/sh\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/bin/sh\n"
)
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n[Mail]\r\nMAPI=1\r\n"
BOOT_INI = (
    "[boot loader]\r\ntimeout=30\r\n"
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


def lookup(path):
    p = path.replace("\\", "/")
    if OS.startswith("windows"):
        key = "c:" + posixpath.normpath("/" + p.lower().lstrip("c:").lstrip("/"))
        return FILES.get(key)
    return FILES.get(posixpath.normpath("/" + p.lstrip("/")))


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
        if self.path.split("?")[0] != SCRIPT:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        self._send(200, "")

    def do_POST(self):
        if self.path.split("?")[0] != SCRIPT:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length).decode("latin-1")
        abspath = ""
        for k, v in parse_qsl(raw, keep_blank_values=True, encoding="latin-1"):
            if k == "abspath":
                abspath = v
        if MODE == "blanket":
            self._send(200, PASSWD)
            return
        if MODE == "honeypot":
            self._send(200, PASSWD if abspath.split("\0")[0].endswith("etc/passwd") else "")
            return
        target = abspath + "wp-load.php"
        if "\0" in target:
            target = target.split("\0")[0] if MODE == "vuln" else None
        self._send(200, (lookup(target) or "") if target else "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
