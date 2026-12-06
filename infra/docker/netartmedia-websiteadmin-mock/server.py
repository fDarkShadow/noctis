#!/usr/bin/env python3
# Mock for CVE-2010-3688 — NetArtMEDIA WebSiteAdmin ADMIN/login.php "lng"
# local file inclusion.
#
# The vendor source is not public. The advisory only says that "lng" in
# ADMIN/login.php selects the language file to include; this mock models it as
#     include(WSA_PREFIX . $_GET["lng"] . ".php");
# (prefix unknown, so configurable: a directory "lang/" by default, or a
# file-name stem such as "../include/texts_"; the ".php" suffix is implied by
# the source NASL's check). PHP collapses ".." lexically when opening the
# include, so a missing "texts_.." component does not stop the traversal; it
# only uses up one "../" (checked with PHP 8.3 under php -S). On PHP < 5.3.4
# (magic_quotes_gpc off) a NUL byte cuts the ".php" suffix; include() prints a
# file with no PHP tags as-is. A missing file prints PHP's include warning when
# display_errors is on.
#
# WSA_MODE
#   vuln     : the code above on PHP 5.2 (NUL cut), display_errors on.
#   newphp   : the code above on PHP >= 5.3.4 (a NUL path never exists),
#              display_errors on — only the include-warning branch can fire.
#   noerrors : as newphp with display_errors off — nothing to prove (clean).
#   patched  : lng limited to the installed languages ([a-z]{2} + file
#              exists), any other value falls back to "en" — no include of the
#              requested path, no warning.
#   stripped : a naive fix removing every "../" from lng — the include
#              warning still appears but without "../" (clean).
#   blanket  : prints /etc/passwd on every ADMIN/login.php request (clean:
#              absent-file control).
#   honeypot : fake /etc/passwd for any lng ENDING in etc/passwd (clean: the
#              control path ends with the same file).
#   othererror : the login page always prints an unrelated include warning
#              ("failed to open stream: No such file or directory" for a
#              missing skin file) — the source NASL's check matches it; the
#              feed must not (clean).
# WSA_OS
#   linux (default) / windows (only c:/windows/win.ini) / windows-bootini
#   (only c:/boot.ini).
# WSA_DIR
#   WebSiteAdmin folder, default "/websiteadmin"; other paths answer 404.
# WSA_PREFIX
#   text in front of lng in the include path, default "lang/".
# WSA_MARKERS
#   index (default): the NetArt / WebSiteAdmin markers are on index.php.
#   login          : index.php is a custom page without markers; only the
#                    ADMIN/login.php footer carries them.
#   none           : no markers anywhere (not WebSiteAdmin → clean).
import os
import posixpath
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("WSA_MODE", "patched")
OS = os.environ.get("WSA_OS", "linux")
DIR = os.environ.get("WSA_DIR", "/websiteadmin")
MARKERS = os.environ.get("WSA_MARKERS", "index")
INDEX = DIR + "/index.php"
LOGIN = DIR + "/ADMIN/login.php"
if OS.startswith("windows"):
    ADMIN_DIR = "c:/inetpub/wwwroot" + DIR + "/ADMIN"
else:
    ADMIN_DIR = "/var/www/html" + DIR + "/ADMIN"
PREFIX = os.environ.get("WSA_PREFIX", "lang/")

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
# Installed language files (PHP-only, print nothing), under both prefixes.
for code in ("en", "fr", "de"):
    for pre in ("lang/", "../include/texts_"):
        f = posixpath.normpath(ADMIN_DIR + "/" + pre + code + ".php")
        FILES[f.lower() if OS.startswith("windows") else f] = ""
MARKED_FOOTER = ('<div class="footer">Powered by <a href="http://www.netartmedia.net">NetArt'
                 ' Media</a> - <a href="http://www.websiteadmin.biz">WebSiteAdmin</a></div>\n')


def resolve(filename):
    """include() of filename from ADMIN/: PHP collapses ".." lexically, so a
    file-name stem prefix ("texts_" + "../" = a "texts_.." name) only eats one
    "../" of the traversal. Returns the printed content or None."""
    p = filename.replace("\\", "/")
    if OS.startswith("windows"):
        low = p.lower()
        if low.startswith("c:"):
            low = low[2:]
        full = low if low.startswith("/") else ADMIN_DIR[2:].lower() + "/" + low
        return FILES.get("c:" + posixpath.normpath("/" + full.lstrip("/")))
    full = p if p.startswith("/") else ADMIN_DIR + "/" + p
    return FILES.get(posixpath.normpath("/" + full.lstrip("/")))


def warning(path, line):
    return ("<br />\n<b>Warning</b>:  include(%s) [<a href='function.include'>function.include</a>]: "
            "failed to open stream: No such file or directory in <b>%s/login.php</b> on line <b>%d</b><br />\n"
            "<br />\n<b>Warning</b>:  include() [<a href='function.include'>function.include</a>]: "
            "Failed opening '%s' for inclusion (include_path='.:/usr/share/php') in "
            "<b>%s/login.php</b> on line <b>%d</b><br />\n") % (path, ADMIN_DIR, line, path, ADMIN_DIR, line)


def page(title, inner, marked):
    return ("<html>\n<head><title>%s</title></head>\n<body>\n%s\n%s</body>\n</html>\n"
            % (title, inner, MARKED_FOOTER if marked else ""))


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
        if parts.path == INDEX:
            self._send(200, page("Home", "<h1>Welcome</h1>", MARKERS == "index"))
            return
        if parts.path != LOGIN:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        lng = "en"
        for k, v in parse_qsl(parts.query, keep_blank_values=True):
            if k == "lng":
                lng = v
        marked = MARKERS in ("index", "login")
        form = ('<form method="post" action="login.php"><input name="username">'
                '<input type="password" name="password"><input type="submit" value="Login"></form>')
        if MODE == "blanket":
            self._send(200, page("Admin Login", PASSWD + form, marked))
            return
        if MODE == "honeypot":
            out = PASSWD if lng.split("\0")[0].endswith("etc/passwd") else ""
            self._send(200, page("Admin Login", out + form, marked))
            return
        if MODE == "othererror":
            self._send(200, page("Admin Login", warning("../skins/default/header.php", 4) + form, marked))
            return
        if MODE == "patched":
            if not re.fullmatch(r"[a-z]{2}", lng) or resolve(PREFIX + lng + ".php") is None:
                lng = "en"
        if MODE == "stripped":
            lng = lng.replace("../", "")
        filename = PREFIX + lng + ".php"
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
            out = "" if MODE == "noerrors" else warning(shown, 7)
        self._send(200, page("Admin Login", out + form, marked))

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
