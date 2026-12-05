#!/usr/bin/env python3
# Mock for CVE-2009-2223 — LightOpenCMS 0.1 smarty.php local file inclusion.
#
# The real locms/smarty.php does
#     define("SMARTY_DIR", $cwd."/smarty/");
#     require_once(SMARTY_DIR."/Smarty.class.php");
# with $cwd never set by the script, so under PHP register_globals the request
# parameter cwd controls the include path. On PHP < 5.3.4 a "%00" in cwd cuts
# the appended "/smarty//Smarty.class.php" off, and require_once() prints any
# readable text file (no PHP code in it) before the script dies on the missing
# Smarty class.
#
# LOCMS_MODE
#   vuln    : register_globals on, magic_quotes_gpc off, PHP < 5.3.4 — cwd is used, truncated at the
#             first NUL; an existing file is printed, then the fatal error.
#   patched : register_globals off — cwd is ignored, require_once() of
#             "/smarty//Smarty.class.php" fails and only the fatal error comes back.
#   blanket : a tarpit that prints /etc/passwd on every smarty.php request —
#             the feed's absent-file control must keep it from being reported.
# LOCMS_OS
#   linux (default) : /etc/passwd exists.
#   windows         : only c:/windows/win.ini exists.
#   windows-bootini : only c:/boot.ini exists — the feed's boot.ini fallback.
# LOCMS_DIR
#   install path, default "/locms" (so the feed's dir loop is exercised);
#   every other path answers 404.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("LOCMS_MODE", "patched")
OS = os.environ.get("LOCMS_OS", "linux")
DIR = os.environ.get("LOCMS_DIR", "/locms")
DOCROOT = "/var/www" + DIR  # smarty.php's own directory (relative includes)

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
        "<b>%s/smarty.php</b> on line <b>3</b><br />\n"
        "<br />\n<b>Fatal error</b>:  require_once() [<a href='function.require'>"
        "function.require</a>]: Failed opening required '%s' (include_path='.:/usr/share/php') in "
        "<b>%s/smarty.php</b> on line <b>3</b><br />\n" % (path, DOCROOT, path, DOCROOT)
    )


CLASS_FATAL = (
    "<br />\n<b>Fatal error</b>:  Class 'Smarty' not found in <b>%s/smarty.php</b> "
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
        if parts.path != DIR + "/smarty.php":
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        if MODE == "blanket":
            self._send(200, PASSWD + CLASS_FATAL)
            return
        cwd = ""
        if MODE == "vuln":
            for k, v in parse_qsl(parts.query, keep_blank_values=True):
                if k == "cwd":
                    cwd = v
        target = cwd + "/smarty//Smarty.class.php"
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
