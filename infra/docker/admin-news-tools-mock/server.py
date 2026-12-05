#!/usr/bin/env python3
# Mock for CVE-2009-2557 — Admin News Tools 2.5 system/download.php file read.
#
# The real news/system/download.php (as quoted in the original advisory) does
#     header('Content-Disposition: attachment; filename=' . basename($_GET['fichier']));
#     readfile($_GET['fichier']);
# with no check on the path, so "../" sequences (relative to news/system/) or
# an absolute path read any file the web server user can read. A missing file
# only gives PHP's readfile() warning in a 200 reply.
#
# ANT_MODE
#   vuln    : readfile() of the raw fichier value, as above.
#   patched : a hardened download.php — only basename(fichier) is looked up in
#             the upload directory (empty), so traversal gets "Fichier introuvable".
#   blanket : a tarpit that prints /etc/passwd on every download.php request —
#             the feed's absent-file control must keep it from being reported.
#   honeypot: serves a fake /etc/passwd for any fichier ENDING in etc/passwd
#             (whatever the directories before it) — the control path, which
#             ends with the same file, must keep it from being reported.
# ANT_OS
#   linux (default) : /etc/passwd exists.
#   windows         : only c:/windows/win.ini exists.
#   windows-bootini : only c:/boot.ini exists — the feed's boot.ini fallback.
# ANT_DIR
#   path of the "news" folder, default "/news" (the advisory's layout); every
#   other path answers 404.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("ANT_MODE", "patched")
OS = os.environ.get("ANT_OS", "linux")
DIR = os.environ.get("ANT_DIR", "/news")
SCRIPT = DIR + "/system/download.php"
if OS.startswith("windows"):
    SCRIPT_DIR = "c:/inetpub/wwwroot" + DIR + "/system"
else:
    SCRIPT_DIR = "/var/www/html" + DIR + "/system"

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
    """Resolve fichier the way readfile() does, relative to news/system/."""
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
        "<br />\n<b>Warning</b>:  readfile(%s) [<a href='function.readfile'>"
        "function.readfile</a>]: failed to open stream: No such file or directory in "
        "<b>%s/download.php</b> on line <b>4</b><br />\n" % (path, SCRIPT_DIR)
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
        fichier = ""
        for k, v in parse_qsl(parts.query, keep_blank_values=True):
            if k == "fichier":
                fichier = v
        name = posixpath.basename(fichier.replace("\\", "/"))
        if MODE == "blanket":
            self._send(200, PASSWD)
            return
        if MODE == "honeypot":
            if fichier.replace("\\", "/").endswith("etc/passwd"):
                self._send(200, PASSWD)
            else:
                self._send(200, "")
            return
        if MODE != "vuln":
            # Hardened: basename only, looked up in the (empty) upload dir.
            self._send(200, "Fichier introuvable : %s" % name)
            return
        hdr = {"Content-Disposition": "attachment; filename=" + name}
        content = lookup(fichier)
        if content is None:
            self._send(200, warning(fichier), extra=hdr)
        else:
            self._send(200, content, extra=hdr)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
