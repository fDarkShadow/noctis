#!/usr/bin/env python3
# Mock for CVE-2009-0932 — Horde (< 3.2.4 / 3.3.3) Horde_Image driver name traversal.
#
# util/barcode.php hands its "type" parameter to Horde_Image as the driver
# name; the old Horde_Image::factory() then does
#     include_once dirname(__FILE__) . '/Image/' . $driver . '.php';
# with no filtering. "../" sequences leave the driver directory and, on PHP
# before 5.3.4, a NUL byte cuts the ".php" suffix, so any readable file is
# included: a text file is printed as-is, a missing one gives PHP's include
# warnings in a 200 reply.
#
# HORDE0932_MODE
#   vuln    : the include above (NUL truncation emulated).
#   patched : Horde >= 3.2.4 — the driver name is basename()d and checked, the
#             page answers "Unknown image driver".
#   blanket : a tarpit that prints /etc/passwd on every barcode.php request.
#   honeypot: serves a fake /etc/passwd for any type ENDING in etc/passwd.
# HORDE0932_OS   linux (default) | windows (win.ini) | windows-bootini (boot.ini)
# HORDE0932_DIR  Horde base path, default "/horde" ("" = web root)
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, unquote_to_bytes, urlsplit

from mocklib import serve

MODE = os.environ.get("HORDE0932_MODE", "patched")
OS = os.environ.get("HORDE0932_OS", "linux")
DIR = os.environ.get("HORDE0932_DIR", "/horde")
SCRIPT = DIR + "/util/barcode.php"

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

if OS.startswith("windows"):
    DRIVER_DIR = "c:/inetpub/wwwroot" + DIR + "/lib/Horde/Image"
else:
    DRIVER_DIR = "/var/www/html" + DIR + "/lib/Horde/Image"


def lookup(path):
    """Resolve the include path like PHP < 5.3.4: cut at the first NUL byte."""
    p = path.split("\0", 1)[0]
    if p == path:
        p = p + ".php"  # no NUL: the suffix stays and no system file matches
    p = p.replace("\\", "/")
    full = DRIVER_DIR + "/" + p
    if OS.startswith("windows"):
        return FILES.get("c:" + posixpath.normpath(full[2:].lower()))
    return FILES.get(posixpath.normpath(full))


def warning(path):
    return (
        "<br />\n<b>Warning</b>:  include_once(%s/%s.php) [<a href='function.include-once'>"
        "function.include-once</a>]: failed to open stream: No such file or directory in "
        "<b>%s/../Image.php</b> on line <b>57</b><br />\n" % (DRIVER_DIR, path.split("\0")[0], DRIVER_DIR)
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
        typ = ""
        for part in parts.query.split("&"):
            k, _, v = part.partition("=")
            if k == "type":
                typ = unquote_to_bytes(v).decode("latin-1")
        if MODE == "blanket":
            self._send(200, PASSWD)
            return
        if MODE == "honeypot":
            self._send(200, PASSWD if typ.replace("\0", "").endswith("etc/passwd") else "")
            return
        if MODE != "vuln":
            self._send(200, "<html><body>Unknown image driver.</body></html>")
            return
        content = lookup(typ)
        self._send(200, warning(typ) if content is None else content)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
