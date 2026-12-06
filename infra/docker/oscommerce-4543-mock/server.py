#!/usr/bin/env python3
# Mock for CVE-2011-4543 — osCommerce Online Merchant 3.0.2 admin templates_modules LFI.
#
# The real OM/Core/Site/Admin/Application/templates_modules/pages/info.php
# builds an include path from the "set" request parameter with no check on
# "../" sequences; a NUL byte ends the path (PHP < 5.3.4, magic_quotes_gpc
# off). The included file is printed (or executed when it is PHP). A missing
# file gives PHP's include() warning inside a 200 reply.
#
# OSC_MODE
#   vuln    : include of the raw set value, as above.
#   patched : a fixed page — set must be a plain module name, anything else
#             is ignored and the normal page renders.
#   blanket : a tarpit that prints /etc/passwd on every info.php request —
#             the feed's absent-file control must keep it from being reported.
#   honeypot: serves a fake /etc/passwd for any set ENDING in etc/passwd
#             (whatever the directories before it).
# OSC_OS
#   linux (default) : /etc/passwd exists.
#   windows         : only c:/windows/win.ini exists.
#   windows-bootini : only c:/boot.ini exists — the feed's boot.ini fallback.
# OSC_DIR
#   shop folder, default "/oscommerce"; every other path answers 404.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("OSC_MODE", "patched")
OS = os.environ.get("OSC_OS", "linux")
DIR = os.environ.get("OSC_DIR", "/oscommerce")
SCRIPT = DIR + "/OM/Core/Site/Admin/Application/templates_modules/pages/info.php"
BASE = ("c:/inetpub/wwwroot" if OS.startswith("windows") else "/var/www/html") + SCRIPT.rsplit("/", 1)[0]

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "www-data:x:33:33:www-data:/var/www:/bin/sh\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/bin/sh\n"
)
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n[Mail]\r\nMAPI=1\r\n"
BOOT_INI = (
    "[boot loader]\r\ntimeout=30\r\ndefault=multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS\r\n"
    "[operating systems]\r\nmulti(0)disk(0)rdisk(0)partition(1)\\WINDOWS=\"Windows Server 2003\" /fastdetect\r\n"
)
FILES = {"c:/windows/win.ini": WIN_INI} if OS == "windows" else (
    {"c:/boot.ini": BOOT_INI} if OS == "windows-bootini" else {"/etc/passwd": PASSWD})
PAGE = "<html><head><title>osCommerce Online Merchant Administration</title></head><body>Template modules</body></html>"


def lookup(path):
    p = path.replace("\\", "/")
    if OS.startswith("windows"):
        low = p.lower()
        full = low[2:] if low.startswith("c:") else (low if low.startswith("/") else BASE[2:].lower() + "/" + low)
        return FILES.get("c:" + posixpath.normpath("/" + full.lstrip("/")))
    if not p.startswith("/"):
        p = BASE + "/" + p
    return FILES.get(posixpath.normpath("/" + p.lstrip("/")))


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
            return self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
        q = dict(parse_qsl(parts.query, keep_blank_values=True, encoding="latin-1"))
        raw = q.get("set", "")
        if MODE == "blanket":
            return self._send(200, PASSWD)
        if MODE == "honeypot":
            return self._send(200, PASSWD if raw.replace("\\", "/").split("\0")[0].endswith("etc/passwd") else PAGE)
        if MODE != "vuln":
            return self._send(200, PAGE)
        target = raw.split("\0")[0]  # NUL truncation (PHP < 5.3.4)
        content = lookup(target)
        if content is None:
            return self._send(200, "<br />\n<b>Warning</b>:  include(%s) [<a href='function.include'>function.include</a>]: "
                              "failed to open stream: No such file or directory in <b>%s/info.php</b> on line <b>12</b><br />\n"
                              % (target, BASE))
        self._send(200, PAGE.replace("Template modules", "<pre>" + content + "</pre>"))

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
