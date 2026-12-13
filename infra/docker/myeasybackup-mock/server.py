#!/usr/bin/env python3
# Mock for CVE-2012-0898 — WordPress myEASYbackup plugin 1.0.8.1 meb_download.php.
#
# The plugin serves the file named by the POST parameter "dwn_file" from its
# backup folder (wp-content/plugins/myeasybackup/backups/) without stripping
# "../", so enough ../ reach the filesystem root.
#
# MYEASYBACKUP_MODE
#   vuln    : the traversal works.
#   patched : "../" in dwn_file is rejected (403), no file read.
#   blanket : prints /etc/passwd for every POST to the script — the feed's
#             absent-file control must keep it from being reported.
#   honeypot: fake /etc/passwd for any dwn_file ENDING in etc/passwd.
# MYEASYBACKUP_OS
#   linux (default) | windows (c:/windows/win.ini)
# MYEASYBACKUP_DIR
#   WordPress folder, default "" (web root); other paths answer 404.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl

from mocklib import serve

MODE = os.environ.get("MYEASYBACKUP_MODE", "patched")
OS = os.environ.get("MYEASYBACKUP_OS", "linux")
DIR = os.environ.get("MYEASYBACKUP_DIR", "")
SCRIPT = DIR + "/wp-content/plugins/myeasybackup/meb_download.php"
BACKUPS = "/var/www/html/wp-content/plugins/myeasybackup/backups"  # 7 levels deep

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "www-data:x:33:33:www-data:/var/www:/bin/sh\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/bin/sh\n"
)
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n[Mail]\r\nMAPI=1\r\n"
FILES = {"c:/windows/win.ini": WIN_INI} if OS == "windows" else {"/etc/passwd": PASSWD}


def lookup(dwn_file):
    p = posixpath.normpath(BACKUPS + "/" + dwn_file.replace("\\", "/"))
    if OS == "windows":
        return FILES.get("c:" + p.lower())
    return FILES.get(p)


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
        dwn = ""
        for k, v in parse_qsl(raw, keep_blank_values=True, encoding="latin-1"):
            if k == "dwn_file":
                dwn = v
        if MODE == "blanket":
            self._send(200, PASSWD)
        elif MODE == "honeypot":
            self._send(200, PASSWD if dwn.endswith("etc/passwd") else "")
        elif MODE == "patched" and ".." in dwn:
            self._send(403, "Forbidden")
        else:
            self._send(200, lookup(dwn) or "", "application/octet-stream")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
