#!/usr/bin/env python3
# Mock for CVE-2010-1944 — openMairie openCimetiere 2.01 obj/autorisation.class.php
# (reconstructed from the advisory and the source check: the path_om parameter is
# the prefix of an include path with a fixed suffix, no check. "../" sequences
# plus a %00 (PHP < 5.3.4) cut the suffix and read any readable file; a missing
# file gives PHP's "failed to open stream" warning that echoes the path.)
#
# OC_MODE
#   vuln    : include of the raw path_om value as above.
#   patched : path_om ignored, empty 200.
#   blanket : prints /etc/passwd on every request (control must reject it).
#   honeypot: fake /etc/passwd for any path_om ENDING in etc/passwd.
#   warnonly: only the warning echo (no NUL truncation) — the fallback branch.
# OC_OS: linux (default) | windows (only c:/windows/win.ini)
# OC_DIR: install folder, default "/openCimetiere"
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("OC_MODE", "patched")
OS = os.environ.get("OC_OS", "linux")
DIR = os.environ.get("OC_DIR", "/openCimetiere")
SCRIPT = DIR + "/obj/autorisation.class.php"
SCRIPT_DIR = ("c:/inetpub/wwwroot" if OS == "windows" else "/var/www/html") + DIR + "/obj"

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "www-data:x:33:33:www-data:/var/www:/bin/sh\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/bin/sh\n"
)
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n"
FILES = {"c:/windows/win.ini": WIN_INI} if OS == "windows" else {"/etc/passwd": PASSWD}


def lookup(path):
    if "\x00" in path:
        path = path.split("\x00", 1)[0]
    else:
        path = path + "/dbformpdf.class.php"
    p = path.replace("\\", "/")
    if OS == "windows":
        low = p.lower()
        full = low[2:] if low.startswith("c:") else (low if low.startswith("/") else SCRIPT_DIR[2:].lower() + "/" + low)
        return FILES.get("c:" + posixpath.normpath("/" + full.lstrip("/")))
    if not p.startswith("/"):
        p = SCRIPT_DIR + "/" + p
    return FILES.get(posixpath.normpath("/" + p.lstrip("/")))


def warning(path):
    return (
        "<br />\n<b>Warning</b>:  require_once(%s/dbformpdf.class.php) [<a href='function.require-once'>"
        "function.require-once</a>]: failed to open stream: No such file or directory in "
        "<b>%s/autorisation.class.php</b> on line <b>12</b><br />\n" % (path.split("\x00", 1)[0], SCRIPT_DIR)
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
        if parts.path != SCRIPT:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        p = ""
        for k, v in parse_qsl(parts.query, keep_blank_values=True):
            if k == "path_om":
                p = v
        if MODE == "blanket":
            self._send(200, PASSWD)
        elif MODE == "honeypot":
            ok = p.split("\x00", 1)[0].replace("\\", "/").endswith("etc/passwd")
            self._send(200, PASSWD if ok else "")
        elif MODE == "warnonly":
            self._send(200, warning(p))
        elif MODE != "vuln":
            self._send(200, "")
        else:
            content = lookup(p)
            self._send(200, warning(p) if content is None else content)

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
