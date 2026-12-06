#!/usr/bin/env python3
# Mock for CVE-2009-2176 — fuzzylime (cms) 3.03a code/confirm.php and
# code/display.php local file inclusion.
#
# The real 3.03a code (as quoted in the advisory, exploit-db 8978):
#   code/confirm.php : @extract($_GET); ... elseif(isset($e)) {
#                        $filename = "code/mailing/$list.inc.php"; @include $filename; }
#   code/display.php : include "templates/${template}_f.php";   (register_globals on)
# On PHP < 5.3.4 with magic_quotes_gpc off, a %00 cuts the suffix and "../"
# reaches any file; the included file is printed as-is when it holds no PHP.
# mod_php runs with code/ as working directory; PHP collapses ".." lexically,
# so extra "../" levels stop at the root.
#
# FL_MODE
#   vuln    : the includes above.
#   patched : 3.03b-style — list/template reduced to [A-Za-z0-9_-], so a
#             traversal includes nothing (confirm.php) or the default template.
#   blanket : a tarpit printing /proc/version and /etc/passwd on every request
#             — the feed's absent-file control must keep it from being reported.
#   honeypot: serves a fake /proc/version for any parameter ENDING in
#             proc/version (whatever the directories before it) — the control
#             path, which ends with the same file, must keep it from being reported.
# FL_OS
#   linux (default) : /proc/version and /etc/passwd exist.
#   windows         : only c:/windows/win.ini exists.
# FL_SINK
#   both (default) : confirm.php and display.php are vulnerable.
#   display        : confirm.php is absent (404) — the display.php branch must fire.
#   track          : only code/track.php (CVE-2008-5291) answers; confirm/display are 404.
# FL_DIR
#   install folder, default "" (web root); every other path answers 404.
import os
import posixpath
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("FL_MODE", "patched")
OS = os.environ.get("FL_OS", "linux")
SINK = os.environ.get("FL_SINK", "both")
DIR = os.environ.get("FL_DIR", "")
CONFIRM = DIR + "/code/confirm.php"
DISPLAY = DIR + "/code/display.php"
TRACK = DIR + "/code/track.php"
if OS == "windows":
    CODE_DIR = "c:/inetpub/wwwroot" + DIR + "/code"
else:
    CODE_DIR = "/var/www/html" + DIR + "/code"

# Benign canned system files.
VERSION = (
    "Linux version 2.6.18-194.el5 (mockbuild@builder10.centos.org) "
    "(gcc version 4.1.2 20080704 (Red Hat 4.1.2-48)) #1 SMP Fri Apr 2 14:58:14 EDT 2010\n"
)
PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "apache:x:48:48:Apache:/var/www:/sbin/nologin\n"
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
TEMPLATE_F = "<div id=\"footer\">Powered by fuzzylime (cms)</div>\n"
if OS == "windows":
    FILES = {"c:/windows/win.ini": WIN_INI}
else:
    FILES = {"/proc/version": VERSION, "/etc/passwd": PASSWD}
FILES_TEMPLATES = {"templates/default_f.php": TEMPLATE_F}


def lookup(rel):
    """Resolve an include path the way PHP does, relative to code/."""
    rel = rel.split("\0", 1)[0].replace("\\", "/")
    tpl = FILES_TEMPLATES.get(posixpath.normpath(rel))
    if tpl is not None:
        return tpl
    if OS == "windows":
        low = rel.lower()
        if low.startswith("c:"):
            full = low[2:]
        elif low.startswith("/"):
            full = low
        else:
            full = CODE_DIR[2:].lower() + "/" + low
        return FILES.get("c:" + posixpath.normpath("/" + full.lstrip("/")))
    if not rel.startswith("/"):
        rel = CODE_DIR + "/" + rel
    return FILES.get(posixpath.normpath("/" + rel.lstrip("/")))


def page(inner):
    return (
        "<html><head><title>fuzzylime (cms)</title></head><body>\n"
        + inner
        + "\n</body></html>\n"
    )


def warning(fn, path, line):
    return (
        "<br />\n<b>Warning</b>:  %s(%s) [<a href='function.%s'>function.%s</a>]: "
        "failed to open stream: No such file or directory in <b>%s</b> on line <b>%d</b><br />\n"
        % (fn, path.split("\0", 1)[0], fn, fn, CODE_DIR + "/display.php", line)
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
        path = parts.path
        if SINK == "track":
            allowed = ()
        else:
            allowed = (CONFIRM, DISPLAY)
        if path not in allowed or (path == CONFIRM and SINK == "display"):
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        q = {}
        for k, v in parse_qsl(parts.query, keep_blank_values=True):
            q[k[:-2] if k.endswith("[]") else k] = v
        param = q.get("list" if path == CONFIRM else "template")

        if MODE == "blanket":
            self._send(200, page(VERSION + PASSWD))
            return
        if MODE == "honeypot":
            if param is not None and param.split("\0", 1)[0].endswith("proc/version"):
                self._send(200, page(VERSION))
            else:
                self._send(200, page(""))
            return

        if path == CONFIRM:
            if "e" not in q:
                self._send(200, page("<p>Please follow the link in your e-mail to confirm.</p>"))
                return
            lst = param or ""
            if MODE != "vuln":
                lst = re.sub(r"[^A-Za-z0-9_-]", "", lst)
            # @include: a missing file prints nothing.
            content = lookup("code/mailing/%s.inc.php" % lst)
            self._send(200, page("<p>Thank you, your subscription is confirmed.</p>\n" + (content or "")))
            return

        # display.php
        tpl = param if param is not None else "default"
        if MODE != "vuln":
            tpl = re.sub(r"[^A-Za-z0-9_-]", "", tpl) or "default"
            if "templates/%s_f.php" % tpl not in FILES_TEMPLATES:
                tpl = "default"
        inc = "templates/%s_f.php" % tpl
        content = lookup(inc)
        if content is None:
            content = warning("include", inc, 98)
        self._send(200, page("<div id=\"content\">Welcome</div>\n" + content))

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length).decode("latin-1")
        parts = urlsplit(self.path)
        if parts.path == TRACK and SINK != "display":
            self._track(parts, dict(parse_qsl(body, keep_blank_values=True)))
            return
        self.do_GET()

    # CVE-2008-5291 — code/track.php (3.03):
    #   $p = $_GET[p];
    #   if(!isset($_POST[url]) || !isset($_POST[title]) || !isset($_POST[excerpt])) { redirect }
    #   if(file_exists("../blogs/$p.inc.php")) { include "../blogs/$p.inc.php"; }
    def _track(self, parts, post):
        q = dict(parse_qsl(parts.query, keep_blank_values=True))
        p = q.get("p")
        if MODE == "blanket":
            self._send(200, page(VERSION + PASSWD))
            return
        if MODE == "honeypot":
            self._send(200, page(VERSION if p and p.split("\0", 1)[0].endswith("proc/version") else ""))
            return
        if p is None or not all(k in post for k in ("url", "title", "excerpt")):
            self._send(302, "")
            return
        if MODE != "vuln":
            p = re.sub(r"[^A-Za-z0-9_-]", "", p)
        # The ".inc.php" suffix is cut by %00 (PHP < 5.3.4); a missing file prints nothing.
        content = lookup("../blogs/%s.inc.php" % p)
        self._send(200, page("<p>Trackback received.</p>\n" + (content or "")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
