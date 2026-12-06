#!/usr/bin/env python3
# Mock for CVE-2013-1082 — Novell ZENworks Mobile Management DUSAP.php "language"
# local file inclusion (ZMM before 2.7.1, PHP on Windows/IIS).
#
# DUSAP.php includes the file named by the language parameter with no check, so
# a "../" sequence leaves res/languages/ and any readable file is printed.
#
# ZMM_MODE
#   vuln    : the inclusion works.
#   patched : the parameter is validated; no file is ever included.
#   blanket : a tarpit printing win.ini on every DUSAP.php request — the feed's
#             absent-file control must keep it from being reported.
#   honeypot: prints a fake win.ini for any language ENDING in a system file name.
# ZMM_OS
#   windows (default): c:/windows/win.ini      winnt: c:/winnt/win.ini
#   windows-bootini  : only c:/boot.ini
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("ZMM_MODE", "patched")
OS = os.environ.get("ZMM_OS", "windows")
APP_DIR = "/inetpub/wwwroot/mobile"
# ZMM_BASE: "" (script at /DUSAP.php or /mobile/DUSAP.php) or "/mobile" (only /mobile/DUSAP.php)
BASE = os.environ.get("ZMM_BASE", "")

WIN_INI = (
    "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n"
    "[mci extensions]\r\n[files]\r\n[Mail]\r\nMAPI=1\r\n"
)
BOOT_INI = (
    "[boot loader]\r\ntimeout=30\r\n"
    "default=multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS\r\n"
    "[operating systems]\r\n"
    "multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS=\"Windows Server 2003\" /fastdetect\r\n"
)
FILES = {
    "windows": {"/windows/win.ini": WIN_INI},
    "winnt": {"/winnt/win.ini": WIN_INI},
    "windows-bootini": {"/boot.ini": BOOT_INI},
}.get(OS, {"/windows/win.ini": WIN_INI})
FILES["/inetpub/wwwroot/mobile/res/languages/en.php"] = ""

PAGE_HEAD = "<html>\n<head><title>ZENworks Mobile Management</title></head>\n<body>\n"
PAGE_TAIL = "\n</body>\n</html>\n"


def include(path):
    p = path.replace("\\", "/")
    key = posixpath.normpath("/" + (APP_DIR + "/" + p).lstrip("/")).lower()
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
        if parts.path not in ("/DUSAP.php", "/mobile/DUSAP.php") or (BASE and parts.path != BASE + "/DUSAP.php"):
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        lang = ""
        for k, v in parse_qsl(parts.query, keep_blank_values=True):
            if k == "language":
                lang = v
        if MODE == "blanket":
            self._send(200, PAGE_HEAD + WIN_INI + PAGE_TAIL)
        elif MODE == "honeypot":
            hit = lang.lower().endswith(("win.ini", "boot.ini"))
            self._send(200, PAGE_HEAD + (WIN_INI if hit else "") + PAGE_TAIL)
        elif MODE == "vuln":
            self._send(200, PAGE_HEAD + (include(lang) or "") + PAGE_TAIL)
        else:
            self._send(200, PAGE_HEAD + PAGE_TAIL)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
