#!/usr/bin/env python3
# Mock for CVE-2004-0302 / CVE-2004-0303 — OWLS (OWL's Workshop) 1.0 file read.
#
# glossaries/index.php (file) and readings/index.php (filename) open the
# request value as a file name with no check, so an absolute path or ".."
# sequences return any file the web server user can read. A missing file only
# gives PHP's warning in a 200 reply.
#
# OWLS_MODE
#   vuln    : file read of the raw value, as above.
#   patched : the value is only looked up as a name in the (empty) data folder.
#   blanket : a tarpit that prints /etc/passwd on every request to the pages —
#             the feed's absent-file control must keep it from being reported.
#   honeypot: serves a fake /etc/passwd for any value ENDING in etc/passwd.
# OWLS_OS
#   linux (default) : /etc/passwd exists.
#   windows         : only c:/windows/win.ini exists.
#   windows-bootini : only c:/boot.ini exists.
# OWLS_DIR
#   folder of the install, default "/owls" ("" = web root); other paths 404.
# OWLS_PAGES
#   comma list of the pages that exist, default both
#   "glossaries/index.php:file,readings/index.php:filename".
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("OWLS_MODE", "patched")
OS = os.environ.get("OWLS_OS", "linux")
DIR = os.environ.get("OWLS_DIR", "/owls")
PAGES = {}
for item in os.environ.get(
    "OWLS_PAGES", "glossaries/index.php:file,readings/index.php:filename"
).split(","):
    page, param = item.split(":")
    PAGES[DIR + "/" + page] = param
ROOT = "c:/inetpub/wwwroot" if OS.startswith("windows") else "/var/www/html"

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "www-data:x:33:33:www-data:/var/www:/bin/sh\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/bin/sh\n"
)
WIN_INI = (
    "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n"
    "[files]\r\n[Mail]\r\nMAPI=1\r\n"
)
BOOT_INI = (
    "[boot loader]\r\ntimeout=30\r\n"
    "default=multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS\r\n[operating systems]\r\n"
    "multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS=\"Windows Server 2003\" /fastdetect\r\n"
)
if OS == "windows":
    FILES = {"c:/windows/win.ini": WIN_INI}
elif OS == "windows-bootini":
    FILES = {"c:/boot.ini": BOOT_INI}
else:
    FILES = {"/etc/passwd": PASSWD}


def lookup(path):
    p = path.replace("\\", "/")
    if OS.startswith("windows"):
        low = p.lower()
        full = low if low[1:2] == ":" else ROOT + "/" + low
        return FILES.get(posixpath.normpath(full))
    if not p.startswith("/"):
        p = ROOT + DIR + "/" + p
    return FILES.get(posixpath.normpath(p))


def warning(path):
    return (
        "<br />\n<b>Warning</b>:  fopen(%s) [<a href='function.fopen'>function.fopen</a>]: "
        "failed to open stream: No such file or directory in <b>%s/glossaries/index.php</b> "
        "on line <b>12</b><br />\n" % (path, ROOT + DIR)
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
        param = PAGES.get(parts.path)
        if param is None:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        value = ""
        for k, v in parse_qsl(parts.query, keep_blank_values=True):
            if k == param:
                value = v
        if MODE == "blanket":
            self._send(200, PASSWD)
            return
        if MODE == "honeypot":
            self._send(200, PASSWD if value.replace("\\", "/").endswith("etc/passwd") else "")
            return
        if MODE != "vuln":
            self._send(200, "<html><body>File not found</body></html>")
            return
        content = lookup(value)
        self._send(200, warning(value) if content is None else content)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
