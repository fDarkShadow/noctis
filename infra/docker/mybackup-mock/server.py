#!/usr/bin/env python3
# Mock for CVE-2009-4978 — MyBackup 1.4.0 down.php "filename" directory
# traversal.
#
# down.php sends the file named by $_GET["filename"], taken relative to the
# application's backup folder, with no check on "..". On PHP < 5.3.4
# (magic_quotes_gpc off) a NUL byte cuts any suffix, so "../" sequences reach
# any readable file.
#
# MYBACKUP_MODE
#   vuln    : traversal works (path cut at the NUL byte).
#   patched : the file name is reduced to its base name — traversal reads
#             nothing and the page answers an error.
#   blanket : a tarpit that prints /etc/passwd on every down.php request.
#   honeypot: serves a fake /etc/passwd for any "filename" ENDING in
#             etc/passwd (whatever the directories before it).
# MYBACKUP_OS
#   linux (default) : /etc/passwd exists.
#   windows         : only c:/windows/win.ini exists.
#   windows-bootini : only c:/boot.ini exists.
# MYBACKUP_SCRIPT
#   URL path of down.php, default "/mybackup/down.php"; every other path 404s.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("MYBACKUP_MODE", "patched")
OS = os.environ.get("MYBACKUP_OS", "linux")
SCRIPT = os.environ.get("MYBACKUP_SCRIPT", "/mybackup/down.php")
# Backup folder on disk that down.php serves from.
if OS.startswith("windows"):
    ROOT = "c:/inetpub/wwwroot/mybackup/backups"
else:
    ROOT = "/var/www/html/mybackup/backups"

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
# The one shipped backup file the application lists.
BACKUPS = {(ROOT + "/backup.sql").lower(): "-- MyBackup dump\n"}

PAGE_ERR = "<html><body>File not found.</body></html>\n"


def lookup(filename):
    """read of filename (absolute, built from the backup folder).
    Returns the file content or None."""
    p = filename.replace("\\", "/")
    if OS.startswith("windows"):
        key = "c:" + posixpath.normpath("/" + p.lower()[2:].lstrip("/"))
    else:
        key = posixpath.normpath("/" + p.lstrip("/"))
    if key.lower() in BACKUPS:
        return BACKUPS[key.lower()]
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
        fname = ""
        for k, v in parse_qsl(parts.query, keep_blank_values=True):
            if k == "filename":
                fname = v
        if MODE == "blanket":
            self._send(200, PASSWD, "application/octet-stream")
            return
        if MODE == "honeypot":
            if fname.split("\0")[0].endswith("etc/passwd"):
                self._send(200, PASSWD, "application/octet-stream")
            else:
                self._send(200, PAGE_ERR)
            return
        content = None
        if fname != "":
            if MODE == "patched":
                fname = posixpath.basename(fname.replace("\\", "/"))
            filename = ROOT + "/" + fname
            if "\0" in filename:
                # PHP < 5.3.4: the C string ends at the NUL byte.
                filename = filename.split("\0")[0] if MODE == "vuln" else None
            content = lookup(filename) if filename else None
        if content is None:
            self._send(200, PAGE_ERR)
        else:
            self._send(200, content, "application/octet-stream")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
