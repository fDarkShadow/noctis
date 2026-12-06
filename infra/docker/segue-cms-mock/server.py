#!/usr/bin/env python3
# Mock for CVE-2006-5497 — Segue CMS themesettings.inc.php themesdir file inclusion.
#
# The real themes/program/themesettings.inc.php includes a path built from
# $themesdir, never set by the script, so under PHP register_globals the request
# parameter themesdir controls the include path. On PHP < 5.3.4 a "%00" in themesdir cuts
# the appended "/themes/program/themesettings.inc.php" off, and require_once() prints any
# readable text file (no PHP code in it) before the script dies afterwards.
#
# SEGUE_MODE
#   vuln    : register_globals on, magic_quotes_gpc off, PHP < 5.3.4 — themesdir is used, truncated at the
#             first NUL; an existing file is printed, then the fatal error.
#   patched : register_globals off — themesdir is ignored, require_once() of
#             "/themes/program/themesettings.inc.php" fails and only the fatal error comes back.
#   blanket : a tarpit that prints /etc/passwd on every themesettings.inc.php request —
#             the feed's absent-file control must keep it from being reported.
# SEGUE_OS
#   linux (default) : /etc/passwd exists.
#   windows         : only c:/windows/win.ini exists.
#   windows-bootini : only c:/boot.ini exists — the feed's boot.ini fallback.
# SEGUE_DIR
#   install path, default "/segue" (so the feed's dir loop is exercised);
#   every other path answers 404.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("SEGUE_MODE", "patched")
OS = os.environ.get("SEGUE_OS", "linux")
DIR = os.environ.get("SEGUE_DIR", "/segue")
DOCROOT = "/var/www" + DIR  # themesettings.inc.php's own directory (relative includes)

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


def fatal(path):
    return (
        "<br />\n<b>Warning</b>:  require_once(%s) [<a href='function.require-once'>"
        "function.require-once</a>]: failed to open stream: No such file or directory in "
        "<b>%s/themes/program/themesettings.inc.php</b> on line <b>3</b><br />\n"
        "<br />\n<b>Fatal error</b>:  require_once() [<a href='function.require'>"
        "function.require</a>]: Failed opening required '%s' (include_path='.:/usr/share/php') in "
        "<b>%s/themes/program/themesettings.inc.php</b> on line <b>3</b><br />\n" % (path, DOCROOT, path, DOCROOT)
    )


CLASS_FATAL = (
    "<br />\n<b>Fatal error</b>:  Call to undefined function themeinit() in <b>%s/themes/program/themesettings.inc.php</b> "
    "on line <b>5</b><br />\n" % DOCROOT
)


def lookup(path):
    p = path.replace("\\", "/")
    if p.lower().startswith("c:"):
        return FILES.get("c:" + posixpath.normpath("/" + p.lower()[2:].lstrip("/")))
    if not p.startswith("/"):
        p = DOCROOT + "/" + p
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
        if parts.path != DIR + "/themes/program/themesettings.inc.php":
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        if MODE == "blanket":
            self._send(200, PASSWD + CLASS_FATAL)
            return
        themesdir = ""
        if MODE == "vuln":
            for k, v in parse_qsl(parts.query, keep_blank_values=True):
                if k == "themesdir":
                    themesdir = v
        target = themesdir + "/themes/program/themesettings.inc.php"
        if "\0" in target:
            target = target.split("\0", 1)[0]  # PHP < 5.3.4 C-string truncation
        content = lookup(target)
        if content is None:
            self._send(200, fatal(target))
        else:
            self._send(200, content + CLASS_FATAL)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
