#!/usr/bin/env python3
# Mock for CVE-2009-4723 — Netpet CMS 1.9 netpet/confirm.php "language" local
# file inclusion.
#
# The real confirm.php (as quoted in the original advisory, exploit-db 9333) does
#     $selLang = $_GET['language'];
#     if($selLang!=""){
#         include $netpetfolder."netpet/languages/".$selLang.".lang.php";
# with no check on "language". On PHP < 5.3.4 (magic_quotes_gpc off) a NUL
# byte cuts the path before ".lang.php", so "../" sequences reach any readable
# file; include() prints a file with no PHP tags as-is. A missing file only
# raises a warning (display_errors off here) and the page goes on.
#
# NETPET_MODE
#   vuln    : the code above on PHP < 5.3.4 (NUL byte cuts the path).
#   patched : the same code on PHP >= 5.3.4 — a path holding a NUL byte is
#             rejected by include(), so traversal includes nothing.
#   blanket : a tarpit that prints /etc/passwd on every confirm.php request —
#             the feed's absent-file control must keep it from being reported.
#   honeypot: serves a fake /etc/passwd for any "language" ENDING in
#             etc/passwd (whatever the directories before it) — the control
#             path, which ends with the same file, must keep it from being
#             reported.
# NETPET_OS
#   linux (default) : /etc/passwd exists.
#   windows         : only c:/windows/win.ini exists.
#   windows-bootini : only c:/boot.ini exists — the feed's boot.ini fallback.
# NETPET_SCRIPT
#   URL path of confirm.php, default "/netpet/confirm.php" (CMS in the web
#   root); every other path answers 404.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("NETPET_MODE", "patched")
OS = os.environ.get("NETPET_OS", "linux")
SCRIPT = os.environ.get("NETPET_SCRIPT", "/netpet/confirm.php")
# CMS root on disk: the folder holding netpet/ ($netpetfolder points there).
if OS.startswith("windows"):
    ROOT = "c:/inetpub/wwwroot"
else:
    ROOT = "/var/www/html"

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
# Shipped language files are PHP only: including them prints nothing.
LANGS = {(ROOT + "/netpet/languages/" + l + ".lang.php").lower(): "" for l in ("en", "de")}

PAGE_HEAD = (
    "<html>\n<head><title>Netpet CMS - Confirmation</title>\n"
    "<meta name=\"generator\" content=\"Netpet CMS 1.9\">\n"
    "<link rel=\"stylesheet\" href=\"css/netpet.css\" type=\"text/css\"></head>\n"
    "<body>\n"
)
PAGE_TAIL = (
    "<div id=\"confirm\"><p>Please confirm your registration.</p></div>\n"
    "<div id=\"footer\">powered by Netpet CMS</div>\n</body>\n</html>\n"
)


def lookup(filename):
    """include() of filename (absolute, built from the CMS root).
    Returns the printed content ("" for a PHP-only file) or None."""
    p = filename.replace("\\", "/")
    if OS.startswith("windows"):
        key = "c:" + posixpath.normpath("/" + p.lower()[2:].lstrip("/"))
    else:
        key = posixpath.normpath("/" + p.lstrip("/"))
    if key.lower() in LANGS:
        return LANGS[key.lower()]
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
        lang = ""
        for k, v in parse_qsl(parts.query, keep_blank_values=True):
            if k == "language":
                lang = v
        if MODE == "blanket":
            self._send(200, PAGE_HEAD + PASSWD + PAGE_TAIL)
            return
        if MODE == "honeypot":
            body = PASSWD if lang.split("\0")[0].endswith("etc/passwd") else ""
            self._send(200, PAGE_HEAD + body + PAGE_TAIL)
            return
        content = None
        if lang != "":
            filename = ROOT + "/netpet/languages/" + lang + ".lang.php"
            if "\0" in filename:
                if MODE == "vuln":
                    # PHP < 5.3.4: the C string ends at the NUL byte.
                    filename = filename.split("\0")[0]
                else:
                    # PHP >= 5.3.4: a path with a NUL byte is never opened.
                    filename = None
            content = lookup(filename) if filename else None
        self._send(200, PAGE_HEAD + (content or "") + PAGE_TAIL)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
