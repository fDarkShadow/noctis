#!/usr/bin/env python3
# Mock for CVE-2010-1999 — openMairie openCatalogue scr/soustab.php
# "dsn[phptype]" local file inclusion.
#
# The real include line is not published (advisory: exploit-db 12475, needs
# register_globals). This mock models
#     include("../dsn/" . $dsn["phptype"] . "/connect.php")
# PHP collapses ".." lexically, a NUL byte cuts the suffix on PHP < 5.3.4, and a
# missing file prints PHP's include warning when display_errors is on.
#
# OC_MODE   vuln | newphp | noerrors | patched | stripped | blanket | honeypot |
#           othererror (an unrelated include warning on every request that
#           ignores the parameter). patched = dsn[phptype] limited to
#           mysql/pgsql; stripped = naive "../" removal.
# OC_OS     linux (default) / windows / windows-bootini
# OC_DIR    application folder, default "/openCatalogue"; other paths answer 404.
import os
import posixpath
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("OC_MODE", "patched")
OS = os.environ.get("OC_OS", "linux")
DIR = os.environ.get("OC_DIR", "/openCatalogue")
PREFIX = "../dsn/"
SUFFIX = "/connect.php"
INDEX = DIR + "/scr/soustab.php"
if OS.startswith("windows"):
    APP_DIR = "c:/inetpub/wwwroot" + DIR
else:
    APP_DIR = "/var/www/html" + DIR

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "www-data:x:33:33:www-data:/var/www:/bin/sh\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/bin/sh\n"
)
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
if OS == "windows":
    FILES = {"c:/windows/win.ini": WIN_INI}
elif OS == "windows-bootini":
    FILES = {"c:/boot.ini": BOOT_INI}
else:
    FILES = {"/etc/passwd": PASSWD}
# The site's own pages, under dsn/.
PAGES = {"mysql": "<h2>Catalogue</h2><p>Liste des documents.</p>\n",
         "pgsql": "<h2>Catalogue</h2><p>Liste des documents.</p>\n"}
for name, html in PAGES.items():
    f = posixpath.normpath(APP_DIR + "/dsn/" + name + "/connect.php")
    FILES[f.lower() if OS.startswith("windows") else f] = html
FOOTER = '<div id="footer">Powered by <a href="http://www.openmairie.org/">openCatalogue</a> 1.024</div>\n'


def resolve(filename):
    """include() of filename from the scr folder: PHP collapses ".."
    lexically. Returns the printed content or None."""
    p = filename.replace("\\", "/")
    if OS.startswith("windows"):
        low = p.lower()
        if low.startswith("c:"):
            low = low[2:]
        full = low if low.startswith("/") else APP_DIR[2:].lower() + "/scr/" + low
        return FILES.get("c:" + posixpath.normpath("/" + full.lstrip("/")))
    full = p if p.startswith("/") else APP_DIR + "/scr/" + p
    return FILES.get(posixpath.normpath("/" + full.lstrip("/")))


def warning(path, line):
    return ("<br />\n<b>Warning</b>:  include(%s) [<a href='function.include'>function.include</a>]: "
            "failed to open stream: No such file or directory in <b>%s/scr/soustab.php</b> on line <b>%d</b><br />\n"
            "<br />\n<b>Warning</b>:  include() [<a href='function.include'>function.include</a>]: "
            "Failed opening '%s' for inclusion (include_path='.:/usr/share/php') in "
            "<b>%s/scr/soustab.php</b> on line <b>%d</b><br />\n") % (path, APP_DIR, line, path, APP_DIR, line)


def page(inner):
    return ("<html>\n<head><title>openCatalogue</title></head>\n<body>\n"
            "<div id=\"menu\"><a href=\"soustab.php?dsn[phptype]=home\">Home</a> | "
            "<a href=\"soustab.php?dsn[phptype]=about\">About</a></div>\n<div id=\"content\">\n%s</div>\n%s</body>\n</html>\n"
            % (inner, FOOTER))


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
        if parts.path != INDEX:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        p = "mysql"
        for k, v in parse_qsl(parts.query, keep_blank_values=True):
            if k == "dsn[phptype]":
                p = v
        if MODE == "blanket":
            self._send(200, page(PASSWD))
            return
        if MODE == "honeypot":
            out = PASSWD if p.split("\0")[0].endswith("etc/passwd") else PAGES["mysql"]
            self._send(200, page(out))
            return
        if MODE == "othererror":
            self._send(200, page(warning("themes/default/header.php", 5) + PAGES["mysql"]))
            return
        if MODE == "patched":
            if not re.fullmatch(r"[a-z0-9_]+", p) or p not in PAGES:
                p = "mysql"
        if MODE == "stripped":
            p = p.replace("../", "")
        filename = PREFIX + p + SUFFIX
        out = None
        if "\0" in filename:
            if MODE == "vuln":
                out = resolve(filename.split("\0")[0])
            # PHP >= 5.3.4: a path holding a NUL byte never opens. PHP prints
            # the path up to the NUL in its warning.
            shown = filename.split("\0")[0]
        else:
            out = resolve(filename)
            shown = filename
        if out is None:
            out = "" if MODE == "noerrors" else warning(shown, 12)
        self._send(200, page(out))

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
