#!/usr/bin/env python3
# Mock for CVE-2012-0996 — 11in1 1.2.1 index.php "class" local file inclusion.
#
# index.php includes a file named by the class parameter with no check:
#     include('classes/'.$_GET['class'].'.php');
# On PHP < 5.3.4 (magic_quotes_gpc off) a NUL byte cuts the path before ".php",
# so "../" sequences reach any readable file; a file with no PHP tags is
# printed as-is. The front page carries the 11in1 meta generator.
#
# ELEVEN_MODE
#   vuln    : the code above on PHP < 5.3.4 (NUL byte cuts the path).
#   patched : the same code on PHP >= 5.3.4 — a path holding a NUL byte is
#             rejected by file_exists(), so traversal includes nothing (the
#             ".php" suffix stays and the system files have none).
#   blanket : a tarpit that prints /etc/passwd on every index.php request —
#             the feed's absent-file control must keep it from being reported.
#   honeypot: serves a fake /etc/passwd for any "class" ENDING in etc/passwd
#             (whatever the directories before it) — the control path, which
#             ends with the same file, must keep it from being reported.
# ELEVEN_OS
#   linux (default) : /etc/passwd exists.
#   windows         : only c:/windows/win.ini exists.
#   windows-bootini : only c:/boot.ini exists — the feed's boot.ini fallback.
# ELEVEN_GENERATOR
#   meta generator of the front page, default "11in1 - http://www.11in1.org";
#   empty = another PHP application with the same flaw (the feed's gate must
#   keep it from being reported).
# ELEVEN_DIR
#   path of the 11in1 folder, default "/11in1"; every other path answers 404.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("ELEVEN_MODE", "patched")
OS = os.environ.get("ELEVEN_OS", "linux")
DIR = os.environ.get("ELEVEN_DIR", "/11in1")
SCRIPT = DIR + "/index.php"
if OS.startswith("windows"):
    APP_DIR = "c:/inetpub/wwwroot" + DIR
else:
    APP_DIR = "/var/www/html" + DIR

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
# A user file under classes/, so a normal "with=<user>" request includes something.
CLASS_FILE = "<?php $pm_user = 'home'; ?>"
if OS == "windows":
    FILES = {"c:/windows/win.ini": WIN_INI}
elif OS == "windows-bootini":
    FILES = {"c:/boot.ini": BOOT_INI}
else:
    FILES = {"/etc/passwd": PASSWD}
CLASSES = {APP_DIR.lower() + "/classes/home.php": ""}

GENERATOR = os.environ.get("ELEVEN_GENERATOR", "11in1 - http://www.11in1.org")
GENERATOR_META = ('<meta name="generator" content="%s" />\n' % GENERATOR) if GENERATOR else ""
PAGE_HEAD = (
    "<html>\n<head><title>Welcome</title>\n"
    + GENERATOR_META +
    "<link rel=\"stylesheet\" href=\"style.css\" type=\"text/css\"></head>\n"
    "<body>\n<div id=\"content\">"
)
PAGE_TAIL = "</div>\n<form method=\"post\" action=\"index.php\">" \
            "<input type=\"text\" name=\"msg\"><input type=\"submit\" value=\"Send\"></form>\n" \
            "</body>\n</html>\n"


def lookup(filename):
    """file_exists() + include() of filename, relative to the 11in1 folder.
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
    if key.lower() in CLASSES:
        return CLASSES[key.lower()]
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
        class_ = ""
        for k, v in parse_qsl(parts.query, keep_blank_values=True):
            if k == "class":
                class_ = v
        if MODE == "blanket":
            self._send(200, PAGE_HEAD + PASSWD + PAGE_TAIL)
            return
        if MODE == "honeypot":
            body = PASSWD if class_.split("\0")[0].endswith("etc/passwd") else ""
            self._send(200, PAGE_HEAD + body + PAGE_TAIL)
            return
        filename = "classes/" + class_ + ".php"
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
