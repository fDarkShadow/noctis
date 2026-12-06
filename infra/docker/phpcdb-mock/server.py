#!/usr/bin/env python3
# Mock for CVE-2010-1537 — phpCDB 1.0 lang_global local file inclusion.
#
# The real phpCDB 1.0 pages (SourceForge phpcdb-1.0.tar.gz) start with
#     include("include/language/$lang_global/firstvisit.php");   (firstvisit.php)
#     include("include/language/$lang_global/newlang.php");      (newlang.php)
# with $lang_global taken from the request by register_globals and never
# checked, before any login or database access. On PHP < 5.3.4
# (magic_quotes_gpc off) a NUL byte cuts the path, so "../" sequences reach
# any readable file; include() prints a file with no PHP tags as-is, at the
# top of the page. A failed include() prints a warning and the page goes on.
#
# PHPCDB_MODE
#   vuln    : the code above on PHP < 5.3.4 (NUL byte cuts the path).
#   patched : the same code on PHP >= 5.3.4 — a path holding a NUL byte is
#             refused by include(), so traversal includes nothing.
#   blanket : a tarpit that prints /etc/passwd on every page request — the
#             feed's absent-file control must keep it from being reported.
#   honeypot: serves a fake /etc/passwd for any lang_global ENDING in
#             etc/passwd (whatever the directories before it) — the control
#             path, which ends with the same file, must keep it from being
#             reported.
# PHPCDB_OS
#   linux (default) : /etc/passwd exists.
#   windows         : only c:/windows/win.ini exists.
#   windows-bootini : only c:/boot.ini exists — the feed's boot.ini fallback.
# PHPCDB_DIR
#   path of the phpCDB folder, default "/phpcdb"; every other path answers 404.
# PHPCDB_NO_FIRSTVISIT
#   "1": firstvisit.php was removed (404) — the feed's newlang.php pass must fire.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("PHPCDB_MODE", "patched")
OS = os.environ.get("PHPCDB_OS", "linux")
DIR = os.environ.get("PHPCDB_DIR", "/phpcdb")
PAGES = ["newlang"]
if os.environ.get("PHPCDB_NO_FIRSTVISIT", "") != "1":
    PAGES.append("firstvisit")
SCRIPTS = {DIR + "/" + p + ".php": p for p in PAGES}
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
if OS == "windows":
    FILES = {"c:/windows/win.ini": WIN_INI}
elif OS == "windows-bootini":
    FILES = {"c:/boot.ini": BOOT_INI}
else:
    FILES = {"/etc/passwd": PASSWD}
# The shipped language files define constants only (PHP code, no output).
LANG_FILES = {
    (APP_DIR + "/include/language/" + lang + "/" + page + ".php").lower(): ""
    for lang in ("english", "francais") for page in ("firstvisit", "newlang")
}

TITLES = {"firstvisit": "Registration here !", "newlang": "New language"}


def page_body(page, defined):
    title = TITLES[page] if defined else "TITLE"
    return (
        "<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 4.01 Transitional//EN\">\n"
        "<html>\n  <head>\n    <title>" + title + "</title>\n"
        "    <link rel=\"stylesheet\" type=\"text/css\" href=\"RIGHT.css\">\n"
        "  </head>\n  <center><h1>" + title + "<h1></center>\n  <body>\n"
        "  <form name'frm' action='recordnewuser.php' method=get>\n"
        "  </form>\n  </body>\n</html>\n"
    )


def lookup(filename):
    """include() of filename, relative to the phpCDB folder.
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
    if key.lower() in LANG_FILES:
        return LANG_FILES[key.lower()]
    return FILES.get(key)


def warning(page, filename):
    shown = filename.replace("\0", "")
    return (
        "<br />\n<b>Warning</b>:  include(" + shown + "): failed to open stream: "
        "No such file or directory in <b>" + APP_DIR + "/" + page + ".php</b> on line 13<br />\n"
        "<br />\n<b>Warning</b>:  include(): Failed opening '" + shown + "' for inclusion "
        "(include_path='.:/usr/share/php') in <b>" + APP_DIR + "/" + page + ".php</b> on line 13<br />\n"
    )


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
        page = SCRIPTS.get(parts.path)
        if page is None:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        lang = ""
        for k, v in parse_qsl(parts.query, keep_blank_values=True):
            if k == "lang_global":
                lang = v
        if MODE == "blanket":
            self._send(200, PASSWD + page_body(page, False))
            return
        if MODE == "honeypot":
            body = PASSWD if lang.split("\0")[0].endswith("etc/passwd") else ""
            self._send(200, body + page_body(page, False))
            return
        filename = "include/language/" + lang + "/" + page + ".php"
        content = None
        if "\0" in filename:
            if MODE == "vuln":
                # PHP < 5.3.4: the C string ends at the NUL byte.
                content = lookup(filename.split("\0")[0])
            # PHP >= 5.3.4: a path with a NUL byte is refused.
        else:
            content = lookup(filename)
        if content is None:
            self._send(200, warning(page, filename) + page_body(page, False))
        else:
            self._send(200, content + page_body(page, content == ""))

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
