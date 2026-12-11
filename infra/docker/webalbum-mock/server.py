#!/usr/bin/env python3
# Mock for CVE-2006-1480 — WEBalbum skin2 cookie local file inclusion.
#
# Real behaviour (WEBalbum 2.x, PHP): the skin2 cookie is used unchecked in the
# path of the skin file that index.php includes, e.g.
#       include("skins/" . $_COOKIE['skin2'] . "/inc_main.php");
# so "../" reaches any readable file, and a NUL byte (PHP < 5.3.4,
# magic_quotes_gpc off) cuts the suffix off. PHP url-decodes cookie values, so
# "%00" in the Cookie header becomes the NUL byte. PHP resolves the "../"
# lexically, so missing directories in between don't matter.
#
# WEBALBUM_MODE
#   vuln     : the inclusion above.
#   patched  : skin2 reduced to the name of an installed skin.
#   blanket  : a tarpit printing /etc/passwd on every request — the feed's
#              absent-file control must keep it from being reported.
#   honeypot : a fake /etc/passwd for any skin2 value ENDING in etc/passwd —
#              the control path, which ends the same way, must keep it from
#              being reported.
#   nomarker : vulnerable behaviour but the page is not WEBalbum's (no
#              "WEBalbum " marker) — the scope gate must keep it out.
# WEBALBUM_OS
#   linux (default) : /etc/passwd exists.
#   windows         : only c:/windows/win.ini exists.
# WEBALBUM_DIR
#   path of the WEBalbum folder, default "" (web root); other paths answer 404.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from http.cookies import SimpleCookie
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("WEBALBUM_MODE", "patched")
OS = os.environ.get("WEBALBUM_OS", "linux")
DIR = os.environ.get("WEBALBUM_DIR", "")
APP_DIR = ("c:/inetpub/wwwroot" if OS == "windows" else "/var/www/html") + DIR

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
FILES = {"c:/windows/win.ini": WIN_INI} if OS == "windows" else {"/etc/passwd": PASSWD}
APP_FILES = {"skins/default/inc_main.php": "", "skins/blue/inc_main.php": ""}
SKINS = ("default", "blue")

TITLE = "WEBalbum 2.4b" if MODE != "nomarker" else "Photo gallery"
PAGE = (
    "<html><head><title>%s</title></head><body>\n<h1>Albums</h1>\n"
    "<div class=\"footer\">Powered by %s</div>\n</body></html>\n" % (TITLE, TITLE)
)


def include(rel):
    """include() of a relative path from the app folder; the NUL byte cuts the
    path (PHP < 5.3.4). Returns the printed content or None."""
    p = rel.split("\0")[0].replace("\\", "/")
    for k, v in APP_FILES.items():
        if posixpath.normpath(p) == k:
            return v
    if OS == "windows":
        key = "c:" + posixpath.normpath("/" + (APP_DIR[2:] + "/" + p).lower().lstrip("/"))
    else:
        key = posixpath.normpath("/" + (APP_DIR + "/" + p).lstrip("/"))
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

    def _cookies(self):
        c = SimpleCookie()
        try:
            c.load(self.headers.get("Cookie", ""))
        except Exception:
            return {}
        return {k: unquote(m.value) for k, m in c.items()}  # PHP url-decodes

    def do_GET(self):
        path = urlsplit(self.path).path
        if path not in (DIR + "/index.php", DIR + "/") and not (DIR == "" and path == "/"):
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        skin = self._cookies().get("skin2", "default")
        if MODE == "blanket":
            self._send(200, PASSWD + PAGE)
            return
        if MODE == "honeypot":
            fake = PASSWD if skin.split("\0")[0].endswith("etc/passwd") else ""
            self._send(200, fake + PAGE)
            return
        if MODE == "patched":
            skin = skin if skin in SKINS else "default"
        out = include("skins/%s/inc_main.php" % skin) or ""
        self._send(200, out + PAGE)

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
