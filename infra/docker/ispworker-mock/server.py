#!/usr/bin/env python3
# Mock for CVE-2007-5813 — ISPworker 1.21/1.23 module/ticket/download.php ticketid traversal.
#
# download.php reads the file named by ticketid with no check (reconstructed
# from the advisory):
#     readfile('tickets/' . $_GET['ticketid']);
# On PHP < 5.3.4 (magic_quotes_gpc off) a NUL byte cuts the path, so "../"
# sequences reach any readable file.
#
# ISPWORKER_MODE
#   vuln    : the code above.
#   patched : the ticketid is reduced to its base name — traversal reads nothing.
#   blanket : prints /etc/passwd on every download.php request — the feed's
#             absent-file control must keep it from being reported.
#   honeypot: fake /etc/passwd for any ticketid ENDING in etc/passwd.
#   nogate  : vulnerable download.php but no ISPworker login page — gate must stop the feed.
# ISPWORKER_OS : linux (default) | windows (only c:/windows/win.ini exists)
# ISPWORKER_DIR: ISPworker folder, default "" (web root).
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("ISPWORKER_MODE", "patched")
OS = os.environ.get("ISPWORKER_OS", "linux")
DIR = os.environ.get("ISPWORKER_DIR", "")
LOGIN = DIR + "/module/biz/index.php"
DOWNLOAD = DIR + "/module/ticket/download.php"
APP_DIR = ("c:/inetpub/wwwroot" if OS == "windows" else "/var/www/html") + DIR

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "www-data:x:33:33:www-data:/var/www:/bin/sh\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/bin/sh\n"
)
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[files]\r\nMAPI=1\r\n"
FILES = {"c:/windows/win.ini": WIN_INI} if OS == "windows" else {"/etc/passwd": PASSWD}

LOGIN_PAGE = (
    "<html><head><title>Login - ISPworker</title></head><body>"
    "<form method=\"post\" onsubmit=\"return start_authentication(this)\">"
    "<input name=\"user\"><input name=\"pass\" type=\"password\"></form></body></html>"
)


def read(name):
    p = name.replace("\\", "/")
    if OS == "windows":
        low = p.lower()
        full = low[2:] if low.startswith("c:") else (low if low.startswith("/") else APP_DIR[2:] + "/tickets/" + low)
        key = "c:" + posixpath.normpath("/" + full.lstrip("/"))
    else:
        if not p.startswith("/"):
            p = APP_DIR + "/tickets/" + p
        key = posixpath.normpath("/" + p.lstrip("/"))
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
        if parts.path == LOGIN and MODE != "nogate":
            self._send(200, LOGIN_PAGE)
            return
        if parts.path != DOWNLOAD:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        tid = ""
        for k, v in parse_qsl(parts.query, keep_blank_values=True):
            if k == "ticketid":
                tid = v
        if MODE == "blanket":
            self._send(200, PASSWD, "application/octet-stream")
            return
        if MODE == "honeypot":
            self._send(200, PASSWD if tid.split("\0")[0].endswith("etc/passwd") else "", "application/octet-stream")
            return
        if MODE == "patched":
            tid = posixpath.basename(tid.split("\0")[0].replace("\\", "/"))
        elif "\0" in tid:
            tid = tid.split("\0")[0]
        self._send(200, read(tid) or "", "application/octet-stream")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
