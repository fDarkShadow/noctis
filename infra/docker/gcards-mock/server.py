#!/usr/bin/env python3
# Mock for CVE-2006-1346 — gCards <= 1.45 index.php / inc/setLang.php directory traversal.
#
# Reconstructed from the advisory and the error messages quoted by the detection
# plugin: index.php?setLang=<x>&lang[<x>][file]=<path> includes
# "inc/lang/<path>" (PHP collapses ".." lexically, so extra "../" stop at the
# root); a file without PHP code is printed as-is, a missing one gives
# "failed to open stream" with the inc/lang path.
#
# GC_MODE
#   vuln    : the include above.
#   patched : 1.46-style — the language file is taken from a fixed list, the
#             lang[][file] parameter is ignored.
#   blanket : a tarpit printing /proc/version and /etc/passwd on every request.
#   honeypot: fake /proc/version for any file parameter ENDING in proc/version.
# GC_OS  linux (default) | windows (only c:/windows/win.ini exists)
# GC_DIR install folder, default "" (web root); every other path answers 404.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("GC_MODE", "patched")
OS = os.environ.get("GC_OS", "linux")
DIR = os.environ.get("GC_DIR", "")
INDEX = DIR + "/index.php"
BASE = ("c:/inetpub/wwwroot" if OS == "windows" else "/var/www/html") + DIR

VERSION = (
    "Linux version 2.6.18-194.el5 (mockbuild@builder10.centos.org) "
    "(gcc version 4.1.2 20080704 (Red Hat 4.1.2-48)) #1 SMP Fri Apr 2 14:58:14 EDT 2010\n"
)
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n"
FILES = {"c:/windows/win.ini": WIN_INI} if OS == "windows" else {"/proc/version": VERSION, "/etc/passwd": PASSWD}
LANG_FILE = "inc/lang/english/english.php"  # holds only PHP, prints nothing


def lookup(rel):
    rel = rel.replace("\\", "/")
    if OS == "windows":
        low = rel.lower()
        full = low[2:] if low.startswith("c:") else (low if low.startswith("/") else BASE[2:].lower() + "/" + low)
        return FILES.get("c:" + posixpath.normpath("/" + full.lstrip("/")))
    if not rel.startswith("/"):
        rel = BASE + "/" + rel
    return FILES.get(posixpath.normpath(rel))


def page(inner):
    return (
        "<html><head><title>gCards</title></head><body>\n" + inner +
        "\n<p><a href=\"http://www.gregphoto.net/gcards/\">gCards</a> v.1.45 - Graphics by Greg gCards</p>\n"
        "</body></html>\n"
    )


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path != INDEX:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        q = dict(parse_qsl(parts.query, keep_blank_values=True))
        fparam = next((v for k, v in q.items() if k.startswith("lang[") and k.endswith("][file]")), None)
        if MODE == "blanket":
            self._send(200, page(VERSION + PASSWD))
        elif MODE == "honeypot":
            self._send(200, page(VERSION if fparam and fparam.endswith("proc/version") else ""))
        elif MODE == "vuln" and fparam is not None:
            content = lookup("inc/lang/" + fparam)
            if content is None:
                content = ("<br />\n<b>Warning</b>:  main(inc/lang/%s) [function.main]: failed to open "
                           "stream: No such file or directory in <b>%s/index.php</b> on line <b>9</b><br />\n"
                           % (fparam, BASE))
            self._send(200, page(content))
        else:
            self._send(200, page("<p>Welcome to gCards</p>"))

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
