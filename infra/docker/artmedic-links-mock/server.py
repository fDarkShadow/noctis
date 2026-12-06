#!/usr/bin/env python3
# Mock for artmedic links 5 (artmedic_links5) index.php "id" file read /
# remote URL fetch — CVE-2004-0624, CVE-2006-4905.
#
# The real script is unmaintained and its source is no longer published. Per
# the advisories, index.php hands the id parameter to readfile() unchecked:
# index.php?id=<file> prints any readable file (PHP sources as raw text) and
# index.php?id=<url> fetches the URL (allow_url_fopen). The reconstruction of
# index.php below is the minimal shape that matches both advisories and the
# reference check (which looks for the require("linksscript/include.php");
# line in the reply to index.php?id=index.php).
#
# ARTMEDIC_MODE
#   vuln     : readfile() of the raw id value (files, then http(s) URLs).
#   basedir  : vuln, but open_basedir keeps readfile() inside the script
#              folder: index.php?id=index.php still leaks the source, system
#              files only give a warning (the feed's source-only branch).
#   patched  : a hardened index.php — id must be a numeric link id; anything
#              else shows the normal link list.
#   blanket  : a tarpit that prints the index.php source and /etc/passwd on
#              every index.php request — the feed's absent-file control must
#              keep it from being reported.
#   static   : PHP not running — every index.php request returns the raw
#              source as a static file; the feed's no-id control must keep
#              it from being reported.
#   honeypot : leaks the source for id=index.php and serves a fake /etc/passwd
#              for any id ENDING in etc/passwd — the control path, which ends
#              with the same file, must keep it from being reported.
# ARTMEDIC_OS
#   linux (default) : /etc/passwd exists.
#   windows         : only c:/windows/win.ini exists.
#   windows-bootini : only c:/boot.ini exists — the feed's boot.ini fallback.
# ARTMEDIC_DIR
#   folder of the script, default "/artmedic_links5" (the advisory's layout);
#   every other path answers 404.
import os
import posixpath
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("ARTMEDIC_MODE", "patched")
OS = os.environ.get("ARTMEDIC_OS", "linux")
DIR = os.environ.get("ARTMEDIC_DIR", "/artmedic_links5")
SCRIPT = DIR + "/index.php"
if OS.startswith("windows"):
    SCRIPT_DIR = "c:/inetpub/wwwroot" + DIR
else:
    SCRIPT_DIR = "/var/www/html" + DIR

# Reconstructed index.php (vulnerable).
SOURCE = (
    "<?php\n"
    "// artmedic links 5.0 - www.artmedic-phpscripts.de\n"
    "if (isset($id)) {\n"
    "    readfile($id);\n"
    "} else {\n"
    "    require(\"linksscript/include.php\");\n"
    "}\n"
    "?>\n"
)

PAGE = (
    "<html><head><title>artmedic links</title></head><body>\n"
    "<h1>Links</h1>\n"
    "<ul><li><a href=\"index.php?link=1\">Example link</a></li></ul>\n"
    "<p>powered by artmedic links 5.0</p>\n"
    "</body></html>\n"
)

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
if OS.startswith("windows"):
    FILES[SCRIPT_DIR.lower() + "/index.php"] = SOURCE
else:
    FILES[SCRIPT_DIR + "/index.php"] = SOURCE


def resolve(path):
    """Absolute normalised path, the way readfile() resolves id."""
    p = path.replace("\\", "/")
    if OS.startswith("windows"):
        low = p.lower()
        if low.startswith("c:"):
            full = low[2:]
        elif low.startswith("/"):
            full = low
        else:
            full = SCRIPT_DIR[2:].lower() + "/" + low
        return "c:" + posixpath.normpath("/" + full.lstrip("/"))
    if not p.startswith("/"):
        p = SCRIPT_DIR + "/" + p
    return posixpath.normpath("/" + p.lstrip("/"))


def warning(path, why="failed to open stream: No such file or directory"):
    return (
        "<br />\n<b>Warning</b>:  readfile(%s) [<a href='function.readfile'>"
        "function.readfile</a>]: %s in <b>%s/index.php</b> on line <b>4</b><br />\n"
        % (path, why, SCRIPT_DIR)
    )


def readfile(value):
    if value.lower().startswith(("http://", "https://")):
        try:
            with urllib.request.urlopen(value, timeout=5) as r:
                return r.read()
        except Exception:
            return warning(value)
    full = resolve(value)
    if MODE == "basedir":
        base = SCRIPT_DIR.lower() if OS.startswith("windows") else SCRIPT_DIR
        if not full.startswith(base + "/"):
            return warning(
                value,
                "open_basedir restriction in effect. File(%s) is not within the "
                "allowed path(s): (%s)" % (value, SCRIPT_DIR),
            )
    content = FILES.get(full)
    return warning(value) if content is None else content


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
        ident = None
        for k, v in parse_qsl(parts.query, keep_blank_values=True):
            if k == "id":
                ident = v
        if MODE == "static":
            self._send(200, SOURCE, "application/x-httpd-php")
            return
        if MODE == "blanket":
            self._send(200, SOURCE + PASSWD)
            return
        if MODE == "honeypot":
            if ident == "index.php":
                self._send(200, SOURCE)
            elif ident is not None and ident.replace("\\", "/").endswith("etc/passwd"):
                self._send(200, PASSWD)
            else:
                self._send(200, PAGE)
            return
        if MODE in ("vuln", "basedir") and ident is not None:
            self._send(200, readfile(ident))
            return
        # patched (and no id): numeric link ids only, else the link list.
        self._send(200, PAGE)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
