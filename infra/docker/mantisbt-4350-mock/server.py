#!/usr/bin/env python3
# Mock for CVEs 2010-4348/4349/4350 — MantisBT < 1.2.4
# admin/upgrade_unattended.php db_type local file include (the value is
# concatenated into an ADOdb include of "adodb/drivers/adodb-<db_type>.inc.php"
# with no check, so
# "../" sequences plus a %00 (PHP < 5.3.4, magic_quotes_gpc off) cut the suffix
# off and read any file the web server user can read; a missing file only gives
# PHP's include warnings in a 200 reply).
#
# MANTIS_MODE
#   vuln    : include() of the raw page value, NUL-truncated, as above.
#   patched : a fixed script that maps page to a fixed path, so traversal includes nothing (empty 200).
#   blanket : a tarpit that prints /etc/passwd on every request — the feed's
#             absent-file control must keep it from being reported.
#   honeypot: serves a fake /etc/passwd for any page ENDING in etc/passwd
#             (whatever the directories before it) — the control path, which
#             ends with the same file, must keep it from being reported.
# MANTIS_OS
#   linux (default) : /etc/passwd exists.
#   windows         : only c:/windows/win.ini exists.
#   windows-bootini : only c:/boot.ini exists — the feed's boot.ini fallback.
# MANTIS_DIR
#   path of the install folder, default "/mantis"; every other path answers 404.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("MANTIS_MODE", "patched")
OS = os.environ.get("MANTIS_OS", "linux")
DIR = os.environ.get("MANTIS_DIR", "/mantis")
SCRIPT = DIR + "/admin/upgrade_unattended.php"
if OS.startswith("windows"):
    SCRIPT_DIR = "c:/inetpub/wwwroot" + DIR + "/admin"
else:
    SCRIPT_DIR = "/var/www/html" + DIR + "/admin"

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
    """Resolve db_type the way ADOdb does: the value sits between a fixed
    prefix and suffix, the NUL byte truncates the suffix."""
    if "\x00" in path:
        path = path.split("\x00", 1)[0]
    else:
        path = path + ".inc.php"
    path = "../adodb/drivers/adodb-" + path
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
        "<br />\n<b>Warning</b>:  include(adodb/drivers/adodb-%s.inc.php) [<a href='function.include'>"
        "function.include</a>]: failed to open stream: No such file or directory in "
        "<b>%s/adodb/adodb.inc.php</b> on line <b>97</b><br />\n" % (path, SCRIPT_DIR)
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
        page = ""  # db_type value
        for k, v in parse_qsl(parts.query, keep_blank_values=True):
            if k == "db_type":
                page = v
        if MODE == "blanket":
            self._send(200, PASSWD)
            return
        if MODE == "honeypot":
            if page.split("\x00", 1)[0].replace("\\", "/").endswith("etc/passwd"):
                self._send(200, PASSWD)
            else:
                self._send(200, "")
            return
        if MODE != "vuln":
            # Fixed: page is looked up in a whitelist, nothing is included.
            self._send(200, "")
            return
        hdr = {}
        content = lookup(page)
        if content is None:
            self._send(200, warning(page), extra=hdr)
        else:
            self._send(200, content, extra=hdr)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
