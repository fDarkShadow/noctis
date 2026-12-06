#!/usr/bin/env python3
# Mock for CVE-2010-1043 — JaxCMS index.php "p" local file inclusion.
#
# The JaxCMS source is no longer published. The advisory (exploit-db 11359)
# says index.php does
#     include('/pages/'.$_GET['p'].'.php');
# This mock models that include with a configurable prefix (JAX_PREFIX,
# "pages/" relative to the JaxCMS folder by default, or the advisory's
# absolute "/pages/"). PHP collapses ".." lexically when opening the include,
# so a missing prefix folder does not stop the traversal. On PHP < 5.3.4
# (magic_quotes_gpc off) a NUL byte cuts the ".php" suffix; include() prints a
# file with no PHP tags as-is. A missing file prints PHP's include warning when
# display_errors is on.
#
# JAX_MODE
#   vuln     : the code above on PHP 5.2 (NUL cut), display_errors on.
#   newphp   : the code above on PHP >= 5.3.4 (a NUL path never exists),
#              display_errors on — only the include-warning branch can fire.
#   noerrors : as newphp with display_errors off — nothing to prove (clean).
#   patched  : p limited to the site's pages ([a-z0-9_]+ + file exists), any
#              other value falls back to "home" — no include of the requested
#              path, no warning.
#   stripped : a naive fix removing every "../" from p — the include warning
#              still appears but without "../" (clean).
#   blanket  : prints /etc/passwd on every index.php request (clean:
#              absent-file control).
#   honeypot : fake /etc/passwd for any p ENDING in etc/passwd (clean: the
#              control path ends with the same file).
#   othererror : every index.php request prints an unrelated include warning
#              ("failed to open stream: No such file or directory" for a
#              missing theme file) and ignores p — the source NASL's check
#              matches it; the feed must not (clean).
# JAX_OS
#   linux (default) / windows (only c:/windows/win.ini) / windows-bootini
#   (only c:/boot.ini).
# JAX_DIR
#   JaxCMS folder, default "/JaxCMS"; other paths answer 404.
# JAX_PREFIX
#   text in front of p in the include path, default "pages/".
# JAX_MARKERS
#   index (default): the page footer names JaxCMS.
#   none           : no JaxCMS name anywhere (another product → clean).
import os
import posixpath
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("JAX_MODE", "patched")
OS = os.environ.get("JAX_OS", "linux")
DIR = os.environ.get("JAX_DIR", "/JaxCMS")
MARKERS = os.environ.get("JAX_MARKERS", "index")
PREFIX = os.environ.get("JAX_PREFIX", "pages/")
INDEX = DIR + "/index.php"
INDEX_ALT = DIR + "/"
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
# The site's own pages, under both prefixes.
PAGES = {"home": "<h2>Welcome</h2><p>This is the home page.</p>\n",
         "about": "<h2>About</h2><p>About us.</p>\n"}
for name, html in PAGES.items():
    for pre in ("pages/", "/pages/"):
        f = posixpath.normpath(APP_DIR + "/" + pre + name + ".php") if not pre.startswith("/") \
            else posixpath.normpath(pre + name + ".php")
        if OS.startswith("windows") and not f.startswith("c:"):
            f = "c:" + f
        FILES[f.lower() if OS.startswith("windows") else f] = html
FOOTER = '<div id="footer">Powered by <a href="http://www.pixiescripts.com/">JaxCMS</a> 1.0</div>\n'


def resolve(filename):
    """include() of filename from the JaxCMS folder: PHP collapses ".."
    lexically. Returns the printed content or None."""
    p = filename.replace("\\", "/")
    if OS.startswith("windows"):
        low = p.lower()
        if low.startswith("c:"):
            low = low[2:]
        full = low if low.startswith("/") else APP_DIR[2:].lower() + "/" + low
        return FILES.get("c:" + posixpath.normpath("/" + full.lstrip("/")))
    full = p if p.startswith("/") else APP_DIR + "/" + p
    return FILES.get(posixpath.normpath("/" + full.lstrip("/")))


def warning(path, line):
    return ("<br />\n<b>Warning</b>:  include(%s) [<a href='function.include'>function.include</a>]: "
            "failed to open stream: No such file or directory in <b>%s/index.php</b> on line <b>%d</b><br />\n"
            "<br />\n<b>Warning</b>:  include() [<a href='function.include'>function.include</a>]: "
            "Failed opening '%s' for inclusion (include_path='.:/usr/share/php') in "
            "<b>%s/index.php</b> on line <b>%d</b><br />\n") % (path, APP_DIR, line, path, APP_DIR, line)


def page(inner):
    return ("<html>\n<head><title>My Site</title></head>\n<body>\n"
            "<div id=\"menu\"><a href=\"index.php?p=home\">Home</a> | "
            "<a href=\"index.php?p=about\">About</a></div>\n<div id=\"content\">\n%s</div>\n%s</body>\n</html>\n"
            % (inner, FOOTER if MARKERS == "index" else ""))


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
        if parts.path not in (INDEX, INDEX_ALT):
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        p = "home"
        for k, v in parse_qsl(parts.query, keep_blank_values=True):
            if k == "p":
                p = v
        if MODE == "blanket":
            self._send(200, page(PASSWD))
            return
        if MODE == "honeypot":
            out = PASSWD if p.split("\0")[0].endswith("etc/passwd") else PAGES["home"]
            self._send(200, page(out))
            return
        if MODE == "othererror":
            self._send(200, page(warning("themes/default/header.php", 5) + PAGES["home"]))
            return
        if MODE == "patched":
            if not re.fullmatch(r"[a-z0-9_]+", p) or p not in PAGES:
                p = "home"
        if MODE == "stripped":
            p = p.replace("../", "")
        filename = PREFIX + p + ".php"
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
