#!/usr/bin/env python3
# Mock for CVE-2006-1890 — myEvent (myWebland) myevent_path file inclusion.
#
# myEvent 1.x scripts (myevent.php, event.php, initialize.php) build an include
# from the "myevent_path" request parameter without any check when PHP's
# register_globals is on (the original code in initialize.php is of the shape
#     include($myevent_path . "/config.php");  — modeled here, the source is
# not published any more). "../" sequences and absolute paths select any
# directory; on PHP < 5.3.4 (magic_quotes_gpc off) a NUL byte (%00) cuts off
# the "/config.php" suffix, so any file the web server user can read is
# included and printed. A missing file prints PHP's include warning when
# display_errors is on.
#
# MYEV_MODE
#   vuln     : the code above on PHP 5.2 (NUL cut), display_errors on.
#   newphp   : PHP >= 5.3.4 (a NUL path never exists), display_errors on —
#              only the include-warning branch can fire.
#   noerrors : as newphp with display_errors off — nothing to prove (clean).
#   patched  : the parameter is ignored (constant include path) — no include of
#              the requested path, no warning.
#   stripped : a naive fix removing every "../" from the parameter — the
#              warning still appears but without "../" (clean).
#   blanket  : prints /etc/passwd on every myevent.php request (clean).
#   honeypot : fake /etc/passwd for any value ENDING in etc/passwd (clean:
#              the control path ends with the same file).
#   othererror : every request prints an unrelated include warning and ignores
#              the parameter — the source NASL's regex matches it; the feed
#              must not (clean).
# MYEV_OS: linux (default) / windows (only c:/windows/win.ini) / windows-bootini.
# MYEV_DIR: myEvent folder, default "/myevent"; other paths answer 404.
# MYEV_MARKERS: index (default, the page names myEvent) / none (other product).
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("MYEV_MODE", "patched")
OS = os.environ.get("MYEV_OS", "linux")
DIR = os.environ.get("MYEV_DIR", "/myevent")
MARKERS = os.environ.get("MYEV_MARKERS", "index")
INDEX = DIR + "/myevent.php"
INDEX_ALT = DIR + "/index.php"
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
# The application's own config include (prints nothing).
DEFAULT = "includes"
CFG = posixpath.normpath(APP_DIR + "/" + DEFAULT + "/config.php")
FILES[CFG.lower() if OS.startswith("windows") else CFG] = ""
if OS.startswith("windows") and not CFG.startswith("c:"):
    FILES["c:" + CFG.lower()] = ""
CAL = "<h2>Calendar</h2><p>No events.</p>\n"
FOOTER = '<div id="footer">Powered by <a href="http://www.mywebland.com">myEvent</a> 1.4</div>\n'


def resolve(filename):
    """include() of filename from the myEvent folder: PHP collapses ".."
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
            "failed to open stream: No such file or directory in <b>%s/myevent.php</b> on line <b>%d</b><br />\n"
            "<br />\n<b>Warning</b>:  include() [<a href='function.include'>function.include</a>]: "
            "Failed opening '%s' for inclusion (include_path='.:/usr/share/php') in "
            "<b>%s/myevent.php</b> on line <b>%d</b><br />\n") % (path, APP_DIR, line, path, APP_DIR, line)


def page(inner):
    return ("<html>\n<head><title>Events</title></head>\n<body>\n"
            "<div id=\"menu\"><a href=\"myevent.php\">Calendar</a></div>\n<div id=\"content\">\n%s</div>\n%s</body>\n</html>\n"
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
        p = DEFAULT
        for k, v in parse_qsl(parts.query, keep_blank_values=True):
            if k == "myevent_path":
                p = v
        if MODE == "blanket":
            self._send(200, page(PASSWD))
            return
        if MODE == "honeypot":
            out = PASSWD if p.split("\0")[0].endswith("etc/passwd") else CAL
            self._send(200, page(out))
            return
        if MODE == "othererror":
            self._send(200, page(warning("themes/default/header.php", 5) + CAL))
            return
        if MODE == "patched":
            p = DEFAULT
        if MODE == "stripped":
            p = p.replace("../", "")
        filename = p + "/config.php"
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
