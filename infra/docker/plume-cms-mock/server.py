#!/usr/bin/env python3
# Mock for CVE-2006-0725 — Plume CMS 1.0.2 prepend.php manager_path file inclusion.
#
# The real prepend.php includes $_PX_config['manager_path'] . '/conf/config.php' while
# register_globals lets the request set the array. A readable text file named by
# manager_path (NUL-truncated on PHP < 5.3.4) is printed; with allow_url_include on, an
# http(s):// URL is fetched and its body included (remote code execution).
#
# PLUME_MODE
#   vuln    : manager_path is used as above.
#   patched : manager_path is ignored (register_globals off) — empty reply.
#   blanket : a tarpit printing /etc/passwd on every prepend.php request — the feed's
#             absent-file control must keep it from being reported.
# PLUME_OS      linux (default) | windows | windows-bootini
# PLUME_URL_INCLUDE   on (default) | off — allow_url_include
# PLUME_DIR     install path, default "/plume"; every other path answers 404.
import os
import posixpath
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("PLUME_MODE", "patched")
OS = os.environ.get("PLUME_OS", "linux")
URL_INCLUDE = os.environ.get("PLUME_URL_INCLUDE", "on") == "on"
DIR = os.environ.get("PLUME_DIR", "/plume")
SCRIPT = DIR + "/prepend.php"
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
        p = INCDIR + "/" + p  # relative includes resolve from includes/
    if p.lower().startswith("c:"):
        full = "c:" + posixpath.normpath("/" + p[2:].lstrip("/")).lower()
    elif OS.startswith("windows"):
        full = "c:" + posixpath.normpath(p).lower()
    else:
        full = posixpath.normpath(p)
    return FILES.get(full)


def script_path():
    return INCDIR + "/prepend.php"


def include_fail(path):
    return (
        "<br />\n<b>Warning</b>:  include_once(%s): failed to open stream: No such file "
        "or directory in <b>%s</b> on line <b>2</b><br />\n"
        "<br />\n<b>Fatal error</b>:  include_once(): Failed opening required '%s' "
        "(include_path='.:/usr/share/php') in <b>%s</b> on line <b>2</b><br />\n"
        % (path, script_path(), path, script_path())
    )


def url_refused(path):
    return (
        "<br />\n<b>Warning</b>:  include_once(): http:// wrapper is disabled in the server "
        "configuration by allow_url_include=0 in <b>%s</b> on line <b>2</b><br />\n"
        % script_path()
    ) + include_fail(path)


CLASS_FATAL_TMPL = (
    "<br />\n<b>Fatal error</b>:  Class 'PX' not found in <b>%s</b> "
    "on line <b>6</b><br />\n"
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
        parts = urlsplit(self.path)
        if parts.path != SCRIPT:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        class_fatal = CLASS_FATAL_TMPL % script_path()
        if MODE == "blanket":
            self._send(200, PASSWD + class_fatal)
            return
        if MODE != "vuln":
            # register_globals off: manager_path no longer comes from the request.
            self._send(200, "")
            return
        manager_path = ""
        for k, v in parse_qsl(parts.query, keep_blank_values=True):
            if k == "_PX_config[manager_path]":
                manager_path = v
        if manager_path:
            manager_path += "/conf/config.php"  # appended by prepend.php
            if "\0" in manager_path:
                manager_path = manager_path.split("\0", 1)[0]  # PHP < 5.3.4 C-string truncation
        if manager_path.lower().startswith(("http://", "https://")):
            if not URL_INCLUDE:
                self._send(200, url_refused(manager_path))
                return
            try:
                with urllib.request.urlopen(manager_path, timeout=5) as r:
                    body = r.read().decode("utf-8", "replace")
            except Exception:
                self._send(200, include_fail(manager_path))
                return
            self._send(200, body + class_fatal)
            return
        content = lookup(manager_path) if manager_path else None
        if content is None:
            self._send(200, include_fail(manager_path))
        else:
            self._send(200, content + class_fatal)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
