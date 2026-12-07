#!/usr/bin/env python3
# Mock for CVE-2009-1407 — notFTP config.php newlang/languages[..][file] local file inclusion.
#
# config.php of notFTP 1.3.1 does include($languages[$newlang]['file']); both
# newlang and languages[<name>][file] are request parameters (register_globals
# style), so a relative ../ path prints any file (PHP include of a text file
# echoes it); a missing file only gives PHP's include() warnings in a 200 reply.
#
# NOTFTP_MODE
#   vuln    : include() of the raw languages[..][file] value, as above.
#   patched : fixed config.php — the parameter is ignored (fixed template include).
#   blanket : a tarpit that prints /etc/passwd on every config.php request —
#             the feed's absent-file control must keep it from being reported.
#   honeypot: serves a fake /etc/passwd for any languages[..][file] ENDING in etc/passwd
#             (whatever the directories before it) — the control path, which
#             ends with the same file, must keep it from being reported.
# NOTFTP_OS
#   linux (default) : /etc/passwd exists.
#   windows         : only c:/windows/win.ini exists.
#   windows-bootini : only c:/boot.ini exists — the feed's boot.ini fallback.
# NOTFTP_DIR
#   install directory, default "/notftp"; every other path
#   answers 404.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("NOTFTP_MODE", "patched")
OS = os.environ.get("NOTFTP_OS", "linux")
DIR = os.environ.get("NOTFTP_DIR", "/notftp")
SCRIPT = DIR + "/config.php"
if OS.startswith("windows"):
    SCRIPT_DIR = "c:/inetpub/wwwroot" + DIR
else:
    SCRIPT_DIR = "/var/www/html" + DIR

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
    """Resolve languages[..][file] the way include() does."""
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
        "<b>%s/config.php</b> on line <b>4</b><br />\n" % (path, SCRIPT_DIR)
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
        newlang = ""
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        newlang = params.get("newlang", "")
        fichier = params.get("languages[%s][file]" % newlang, "")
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
            # Fixed config.php: the language file is not taken from the request.
            self._send(200, "<html><body>Album</body></html>")
            return
        content = lookup(fichier)
        self._send(200, warning(fichier) if content is None else content)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
