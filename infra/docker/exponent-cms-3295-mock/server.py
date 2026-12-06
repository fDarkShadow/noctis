#!/usr/bin/env python3
# Mock for CVE-2013-3295 — Exponent CMS < 2.2.0 RC1 install/popup.php `page` traversal.
#
# The real 2.2.0 beta 3 code (install/popup.php):
#   $page = (isset($_REQUEST['page']) ? $_REQUEST['page'] : '');
#   if (is_readable('popups/'.$page.'.php')) include('popups/'.$page.'.php');
# 2.2.0 wraps the value in expString::sanitize(). On PHP < 5.3.4 a %00 cuts the
# ".php" suffix and "../" reaches any file; the included file is printed as-is
# when it holds no PHP code.
#
# EXP_MODE
#   vuln    : the include above.
#   patched : page reduced to [A-Za-z0-9_-] (sanitised).
#   blanket : a tarpit printing /proc/version and win.ini on every request.
#   honeypot: serves a fake /proc/version for any page ENDING in proc/version.
# EXP_OS
#   linux (default) : /proc/version exists.   windows : only c:/windows/win.ini.
# EXP_DIR
#   install folder, default "" (web root); every other path answers 404.
import os
import posixpath
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("EXP_MODE", "patched")
OS = os.environ.get("EXP_OS", "linux")
DIR = os.environ.get("EXP_DIR", "")
POPUP = DIR + "/install/popup.php"
BASE = ("c:/inetpub/wwwroot" if OS == "windows" else "/var/www/html") + DIR + "/install"

VERSION = (
    "Linux version 2.6.18-194.el5 (mockbuild@builder10.centos.org) "
    "(gcc version 4.1.2 20080704 (Red Hat 4.1.2-48)) #1 SMP Fri Apr 2 14:58:14 EDT 2010\n"
)
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n"
FILES = {"c:/windows/win.ini": WIN_INI} if OS == "windows" else {"/proc/version": VERSION}
POPUPS = {"welcome": "<p>Welcome to the Exponent installer.</p>\n"}


def lookup(rel):
    """Resolve an include path the way PHP does, relative to install/."""
    rel = rel.split("\0", 1)[0].replace("\\", "/")
    if OS == "windows":
        rel = rel.lower()
        full = "/" + (BASE[2:].lower() + "/" + rel).lstrip("/")
        return FILES.get("c:" + posixpath.normpath(full))
    return FILES.get(posixpath.normpath("/" + (BASE + "/" + rel).lstrip("/")))


def page(inner):
    return (
        "<!DOCTYPE HTML>\n<html><head><title>Exponent CMS : Install Wizard</title>\n"
        '<meta name="Generator" content="Exponent Content Management System - 2.2.0 beta 3" />\n'
        '</head><body><div class="popup_content_area">\n' + inner + "\n</div></body></html>\n"
    )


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
        if parts.path != POPUP:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        p = dict(parse_qsl(parts.query, keep_blank_values=True)).get("page", "")
        if MODE == "blanket":
            self._send(200, page(VERSION + WIN_INI))
            return
        if MODE == "honeypot":
            self._send(200, page(VERSION if p.split("\0", 1)[0].endswith("proc/version") else ""))
            return
        if MODE != "vuln":
            p = re.sub(r"[^A-Za-z0-9_-]", "", p)
        content = POPUPS.get(p) if re.fullmatch(r"[A-Za-z0-9_-]*", p) else None
        if content is None:
            content = lookup("popups/%s.php" % p) or ""
        self._send(200, page(content))

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
