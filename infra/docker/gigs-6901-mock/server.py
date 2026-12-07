#!/usr/bin/env python3
# Mock for CVE-2008-6901 — 2532|Gigs 1.2.2 "language" parameter file inclusion.
#
# In the real application settings.php, deleteuser.php, mini_calendar.php,
# manage_venues.php and manage_gigs.php include a language file chosen by the
# request parameter language. With register_globals on, magic_quotes_gpc off and
# PHP < 5.3.4, "../" climbs out of the language directory and a "%00" cuts the
# appended suffix, so any readable local file is included (a plain text file is
# just printed).
#
# GIGS_MODE
#   vuln    : traversal + NUL truncation work.
#   patched : the language value is ignored (default language file used).
#   blanket : tarpit printing /etc/passwd on every request of the five scripts.
# GIGS_OS   linux (default: /etc/passwd) | windows (c:/windows/win.ini)
# GIGS_DIR  install path, default "/gigs" (so the feed's dir loop is exercised)
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("GIGS_MODE", "patched")
OS = os.environ.get("GIGS_OS", "linux")
DIR = os.environ.get("GIGS_DIR", "/gigs")
SCRIPTS = ("settings.php", "deleteuser.php", "mini_calendar.php",
           "manage_venues.php", "manage_gigs.php")
LANGDIR = "/var/www" + DIR + "/languages/"

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "www-data:x:33:33:www-data:/var/www:/bin/sh\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/bin/sh\n"
)
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n"
FILES = {"c:/windows/win.ini": WIN_INI} if OS == "windows" else {"/etc/passwd": PASSWD}
PAGE = "<html><body><h1>2532|Gigs</h1>%s</body></html>"


def lookup(path):
    p = path.replace("\\", "/")
    if p.startswith("/"):
        p = posixpath.normpath(p)
    else:
        p = posixpath.normpath(LANGDIR + p)
    if OS == "windows":
        p = "c:" + p
    return FILES.get(p.lower() if OS == "windows" else p)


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
        if not any(parts.path == DIR + "/" + s for s in SCRIPTS):
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        if MODE == "blanket":
            self._send(200, PAGE % PASSWD)
            return
        lang = "english"
        if MODE == "vuln":
            for k, v in parse_qsl(parts.query, keep_blank_values=True):
                if k == "language":
                    lang = v
        target = lang + ".php"
        if "\0" in target:
            target = target.split("\0", 1)[0]  # PHP < 5.3.4 C-string truncation
        content = lookup(target)
        if content is None:
            self._send(200, PAGE % ("<b>Warning</b>: include(%s%s): failed to open stream" % (LANGDIR, target)))
        else:
            self._send(200, PAGE % content)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
