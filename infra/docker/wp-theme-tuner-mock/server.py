#!/usr/bin/env python3
# Mock for CVE-2012-0934 — WordPress Theme Tuner 0.7, ajax/savetag.php
# tt-abspath file inclusion.
#
# The real 0.7 script starts with
#     require($_POST['tt-abspath'].'/wp-blog-header.php');
# and is reachable directly. A NUL byte in the value cuts the suffix (PHP < 5.3.4),
# so a readable file is printed; with allow_url_include on, an http(s):// value is
# fetched with the suffix appended (the feed ends it with "?": a query string).
#
# THEMETUNER_MODE
#   vuln    : tt-abspath is required as described above.
#   patched : 0.8 — the require line is gone, the plugin only renders its CSS.
#   blanket : a tarpit printing /etc/passwd on every savetag.php request — the
#             feed's absent-file control must keep it from being reported.
# THEMETUNER_OS: linux (default) | windows (win.ini only) | windows-bootini
# THEMETUNER_URL_INCLUDE: on (default) | off (URLs refused, no fetch)
# THEMETUNER_DIR: WordPress install path, default "/wordpress"; others 404.
import os
import posixpath
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("THEMETUNER_MODE", "patched")
OS = os.environ.get("THEMETUNER_OS", "linux")
URL_INCLUDE = os.environ.get("THEMETUNER_URL_INCLUDE", "on") == "on"
DIR = os.environ.get("THEMETUNER_DIR", "/wordpress")
SCRIPT = DIR + "/wp-content/plugins/theme-tuner/ajax/savetag.php"
if OS.startswith("windows"):
    INCDIR = "c:/xampp/htdocs" + SCRIPT.rsplit("/", 1)[0]
else:
    INCDIR = "/var/www/html" + SCRIPT.rsplit("/", 1)[0]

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


def lookup(path):
    p = path.replace("\\", "/")
    if not p.lower().startswith("c:") and not p.startswith("/"):
        p = INCDIR + "/" + p  # relative includes resolve from ajax/
    if p.lower().startswith("c:"):
        full = "c:" + posixpath.normpath("/" + p[2:].lstrip("/")).lower()
    elif OS.startswith("windows"):
        full = "c:" + posixpath.normpath(p).lower()
    else:
        full = posixpath.normpath(p)
    return FILES.get(full)


def script_path():
    return INCDIR + "/savetag.php"


def include_fail(path):
    return (
        "<br />\n<b>Warning</b>:  require(%s): failed to open stream: No such file "
        "or directory in <b>%s</b> on line <b>2</b><br />\n"
        "<br />\n<b>Fatal error</b>:  require(): Failed opening required '%s' "
        "(include_path='.:/usr/share/php') in <b>%s</b> on line <b>2</b><br />\n"
        % (path, script_path(), path, script_path())
    )


def url_refused(path):
    return (
        "<br />\n<b>Warning</b>:  require(): http:// wrapper is disabled in the server "
        "configuration by allow_url_include=0 in <b>%s</b> on line <b>2</b><br />\n"
        % script_path()
    ) + include_fail(path)


CLASS_FATAL_TMPL = (
    "<br />\n<b>Fatal error</b>:  Class 'ttCss' not found in <b>%s</b> "
    "on line <b>4</b><br />\n"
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
        if urlsplit(self.path).path != SCRIPT:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        # A GET carries no tt-abspath: the real script fails on the empty value.
        self._respond("")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length).decode("latin-1")
        if urlsplit(self.path).path != SCRIPT:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        val = None
        for k, v in parse_qsl(raw, keep_blank_values=True, encoding="latin-1"):
            if k == "tt-abspath":
                val = v
        self._respond(val)

    def _respond(self, val):
        class_fatal = CLASS_FATAL_TMPL % script_path()
        if MODE == "blanket":
            self._send(200, PASSWD + class_fatal)
            return
        if MODE != "vuln":
            # 0.8: the require line is gone, only the CSS render remains.
            self._send(200, "/* noctis mock: theme tuner css */\n", "text/css")
            return
        if val is None:
            val = ""
        target = val + "/wp-blog-header.php"
        if target.lower().startswith(("http://", "https://")):
            if not URL_INCLUDE:
                self._send(200, url_refused(target))
                return
            try:
                with urllib.request.urlopen(target, timeout=5) as r:
                    body = r.read().decode("utf-8", "replace")
            except Exception:
                self._send(200, include_fail(target))
                return
            self._send(200, body + class_fatal)
            return
        # PHP < 5.3.4: a NUL byte ends the file name.
        path = target.split("\0", 1)[0]
        content = lookup(path)
        if content is None:
            self._send(200, include_fail(path))
        else:
            self._send(200, content + class_fatal)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
