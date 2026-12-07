#!/usr/bin/env python3
# Mock for CVE-2010-2618 — AdaptCMS 2.0.0 Beta inc/smarty/libs/init.php
# sitepath file include (reconstructed from the advisory: the sitepath parameter
# is concatenated into a require of <sitepath>/inc/smarty/Smarty.class.php with
# no check, so "../" sequences plus a %00 (PHP < 5.3.4) cut the suffix off and
# read any file the web server user can read; a missing file only gives PHP's
# warnings and the "Class 'Smarty' not found" error in a 200 reply).
#
# ADAPT_MODE
#   vuln    : include() of the raw sitepath value, NUL-truncated, as above.
#   patched : a fixed script that maps sitepath to a fixed path, so traversal includes nothing (empty 200).
#   blanket : a tarpit that prints /etc/passwd on every request — the feed's
#             absent-file control must keep it from being reported.
#   honeypot: serves a fake /etc/passwd for any sitepath ENDING in etc/passwd
#             (whatever the directories before it) — the control path, which
#             ends with the same file, must keep it from being reported.
# ADAPT_OS
#   linux (default) : /etc/passwd exists.
#   windows         : only c:/windows/win.ini exists.
#   windows-bootini : only c:/boot.ini exists — the feed's boot.ini fallback.
# ADAPT_DIR
#   path of the shop folder, default "/adaptcms"; every other path answers 404.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("ADAPT_MODE", "patched")
OS = os.environ.get("ADAPT_OS", "linux")
DIR = os.environ.get("ADAPT_DIR", "/adaptcms")
SCRIPT = DIR + "/inc/smarty/libs/init.php"
if OS.startswith("windows"):
    SCRIPT_DIR = "c:/inetpub/wwwroot" + DIR + "/inc/smarty/libs"
else:
    SCRIPT_DIR = "/var/www/html" + DIR + "/inc/smarty/libs"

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


def lookup(path):
    """Resolve sitepath the way the require does: the value is followed by a fixed
    suffix, which a NUL byte truncates."""
    if "\x00" in path:
        path = path.split("\x00", 1)[0]
    else:
        path = path + "/inc/smarty/Smarty.class.php"
    p = path.replace("\\", "/")
    if OS.startswith("windows"):
        low = p.lower()
        if low.startswith("c:"):
            full = low[2:]
        elif low.startswith("/"):
            full = low
        else:
            full = SCRIPT_DIR[2:].lower() + "/" + low
        return FILES.get("c:" + posixpath.normpath("/" + full.lstrip("/")))
    if not p.startswith("/"):
        p = SCRIPT_DIR + "/" + p
    return FILES.get(posixpath.normpath("/" + p.lstrip("/")))


def warning(path):
    return (
        "<br />\n<b>Warning</b>:  include(%s) [<a href='function.include'>"
        "function.include</a>]: failed to open stream: No such file or directory in "
        "<b>%s/init.php</b> on line <b>12</b><br />\n" % (path, SCRIPT_DIR)
        + "<br />\n<b>Fatal error</b>:  Class 'Smarty' not found in <b>%s/init.php</b> on line <b>9</b><br />\n" % SCRIPT_DIR
    )


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path != SCRIPT:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        sitepath = ""
        for k, v in parse_qsl(parts.query, keep_blank_values=True):
            if k == "sitepath":
                sitepath = v
        if MODE == "blanket":
            self._send(200, PASSWD)
            return
        if MODE == "honeypot":
            if sitepath.split("\x00", 1)[0].replace("\\", "/").endswith("etc/passwd"):
                self._send(200, PASSWD)
            else:
                self._send(200, "")
            return
        if MODE != "vuln":
            # Fixed: sitepath is looked up in a whitelist, nothing is included.
            self._send(200, "")
            return
        hdr = {}
        content = lookup(sitepath)
        if content is None:
            self._send(200, warning(sitepath), extra=hdr)
        else:
            self._send(200, content, extra=hdr)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
