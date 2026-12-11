#!/usr/bin/env python3
# Mock for Zeroboard 4.1pl5 and earlier — CVE-2005-0379 (".." in _zb_path /
# dir: local file read) and CVE-2005-0380 (uninitialised $dir: remote file
# inclusion).
#
# Sinks, as quoted in the January 2005 advisory (STG Security
# SSA-20050113-25) for 4.1pl5, and as fixed in the later 4.1 releases:
#   _head.php               if(eregi(":\/\/",$_zb_path)) $_zb_path="";
#                           include $_zb_path."lib.php";
#   outlogin.php            if(eregi(":\/\/",$_zb_path)) $_zb_path="./";
#                           if(!file_exists($_zb_path."lib.php")) { echo ...; return; }
#                           @include $_zb_path."_head.php";
#   include/write.php       if(eregi(":\/\/",$dir)) $dir=".";
#                           include $dir."/write.php";
#   include/print_category.php  (no check)
#                           if($setup[use_category]) { include "$dir/category_head.php"; ...
#                           include "$dir/category_foot.php"; }
#   skin/zero_vote/login.php    (no check) include "$dir/value.php3";
# The fixed releases add a ".." test (and "^." for print_category.php) that
# resets the path to "./", and include/*.php return at once unless lib.php
# was loaded (if(!defined("_zb_lib_included")) return;).
#
# Vulnerable runtime emulated: register_globals On, magic_quotes_gpc Off,
# PHP < 5.3.4 (a NUL byte ends the include path), allow_url_fopen On and
# display_errors On (PHP 5 warning format).
#
# ZB_MODE
#   vuln    : the 4.1pl5 sinks above.
#   patched : the fixed sinks — no traversal, no URL include.
#   blanket : a tarpit printing /etc/passwd on every request.
#   honeypot: a fake /etc/passwd for any parameter value ENDING in etc/passwd.
#   fetchall: a catch-all site (200 on every path) behind a middlebox that
#             fetches every URL seen in a query string — the feed's soft-404
#             gate must keep it from being reported as a remote inclusion.
# ZB_PL4       off (default) | on — a 4.1pl4 or earlier build (vuln mode): include/write.php
#              also accepts a URL in dir (no "://" check) and check_user_id.php prints
#              the user_id parameter unencoded (CVE-2004-1419, CVE-2004-2738). The
#              pl5 sinks above keep their checks.
# reflect mode: every page under ZB_DIR echoes user_id unencoded (an XSS-looking
#              catch-all that is not Zeroboard-specific).
# ZB_OS        linux (default) | windows (win.ini only) | windows-bootini (boot.ini only)
# ZB_DIR       board folder, default "/bbs"; every other path answers 404.
# ZB_SINKS     comma list of the vulnerable sinks in vuln mode, default all:
#              head,outlogin,write,category,vote — the others behave as fixed.
# ZB_ERRORS    on (default) | off — display_errors Off: no PHP warning text.
# ZB_URL_FOPEN on (default) | off — allow_url_fopen Off: URL includes fail
#              with PHP's "URL file-access is disabled" warning, nothing fetched.
import html
import os
import posixpath
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("ZB_MODE", "patched")
OS = os.environ.get("ZB_OS", "linux")
DIR = os.environ.get("ZB_DIR", "/bbs")
SINKS = set(os.environ.get("ZB_SINKS", "head,outlogin,write,category,vote").split(","))
ERRORS = os.environ.get("ZB_ERRORS", "on") == "on"
URL_FOPEN = os.environ.get("ZB_URL_FOPEN", "on") == "on"
PL4 = os.environ.get("ZB_PL4", "off") == "on"

if OS.startswith("windows"):
    APP_DIR = "c:/apm_setup/htdocs" + DIR
else:
    APP_DIR = "/var/www/html" + DIR

# Benign canned system files (no real secret; root's field is the shadow "x").
PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "apache:x:48:48:Apache:/var/www:/sbin/nologin\n"
    "nobody:x:99:99:Nobody:/:/sbin/nologin\n"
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

# Files of the board itself; PHP-only files print nothing when included.
BOARD_FILES = {
    "lib.php": "",
    "_head.php": "",
    "write.php": "",
    "include/write.php": "",
    "include/print_category.php": "",
    "skin/zero_vote/value.php3": "",
    "skin/zero_vote/category_head.php": "",
    "skin/zero_vote/category_foot.php": "",
}

PAGE_HEAD = "<html><head><title>Zeroboard</title></head>\n<body>\n"
PAGE_TAIL = ("\n<div align=right><a href=http://zeroboard.com target=_blank>"
             "Zeroboard</a> / skin by zero</div>\n</body></html>\n")


def norm(path, cwd):
    """Absolute normalised key for path, relative to cwd (a board subfolder)."""
    p = path.replace("\\", "/")
    if OS.startswith("windows"):
        low = p.lower()
        if low.startswith("c:"):
            full = low[2:]
        elif low.startswith("/"):
            full = low
        else:
            full = cwd[2:].lower() + "/" + low
        return "c:" + posixpath.normpath("/" + full.lstrip("/"))
    if not p.startswith("/"):
        p = cwd + "/" + p
    return posixpath.normpath("/" + p.lstrip("/"))


def board_key(rel):
    return norm(APP_DIR + "/" + rel, APP_DIR)


BOARD = {board_key(k).lower(): v for k, v in BOARD_FILES.items()}


def read_file(path, cwd):
    """include() of a local path: printed content ("" for PHP) or None."""
    path = path.split("\0")[0]  # PHP < 5.3.4: the C string ends at the NUL byte
    key = norm(path, cwd)
    if key.lower() in BOARD:
        return BOARD[key.lower()]
    return FILES.get(key)


def _warn(msg, script, line, silent=False):
    if not ERRORS or silent:
        return ""
    return "<br />\n<b>Warning</b>:  %s in <b>%s%s</b> on line <b>%d</b><br />\n" % (
        msg, APP_DIR, script, line)


def include(target, script, line, cwd, silent=False):
    """PHP include of target (local path or URL) from script; returns output.
    silent: @include — warnings suppressed."""
    def warn(msg, sc, ln):
        return _warn(msg, sc, ln, silent)
    if "://" in target:
        if not URL_FOPEN:
            return (warn("include() [function.include]: URL file-access is disabled "
                         "in the server configuration", script, line)
                    + warn("include(%s) [function.include]: failed to open stream: "
                           "no suitable wrapper could be found" % target, script, line)
                    + warn("include() [function.include]: Failed opening '%s' for "
                           "inclusion (include_path='.:/usr/share/pear')" % target,
                           script, line))
        try:
            with urllib.request.urlopen(target.split("\0")[0], timeout=5) as r:
                data = r.read(4096).decode("latin-1")
            # Plain text without PHP tags is printed as-is (no code is run).
            return data if "<?" not in data else ""
        except Exception:
            return (warn("include(%s) [function.include]: failed to open stream: "
                         "Connection refused" % target, script, line)
                    + warn("include() [function.include]: Failed opening '%s' for "
                           "inclusion (include_path='.:/usr/share/pear')" % target,
                           script, line))
    content = read_file(target, cwd)
    if content is None:
        return (warn("include(%s) [function.include]: failed to open stream: "
                     "No such file or directory" % target.split("\0")[0], script, line)
                + warn("include() [function.include]: Failed opening '%s' for "
                       "inclusion (include_path='.:/usr/share/pear')"
                       % target.split("\0")[0], script, line))
    return content


def vuln(sink):
    return MODE == "vuln" and sink in SINKS


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        q = dict(parse_qsl(parts.query, keep_blank_values=True))
        path = parts.path
        if MODE == "fetchall":
            for v in q.values():
                if v.startswith("http://"):
                    try:
                        urllib.request.urlopen(v.split("\0")[0], timeout=5).read(64)
                    except Exception:
                        pass
            self._send(200, PAGE_HEAD + "<p>Welcome</p>" + PAGE_TAIL)
            return
        if not path.startswith(DIR + "/"):
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        rel = path[len(DIR):]
        if MODE == "reflect":
            self._send(200, PAGE_HEAD + "<p>ZEROBOARD.COM " + q.get("user_id", "") + "</p>" + PAGE_TAIL)
            return
        if MODE == "blanket":
            self._send(200, PAGE_HEAD + PASSWD + PAGE_TAIL)
            return
        if MODE == "honeypot":
            hit = any(v.split("\0")[0].endswith("etc/passwd") for v in q.values())
            self._send(200, PAGE_HEAD + (PASSWD if hit else "") + PAGE_TAIL)
            return

        if rel == "/_head.php":
            zb = q.get("_zb_path", "")
            if "://" in zb:
                zb = ""
            if not vuln("head") and ".." in zb:
                zb = "./"
            out = include(zb + "lib.php", rel, 14, APP_DIR)
            self._send(200, PAGE_HEAD + out + PAGE_TAIL)
        elif rel == "/outlogin.php":
            zb = q.get("_zb_path", "")
            if "://" in zb or (not vuln("outlogin") and ".." in zb):
                zb = "./"
            if read_file(zb + "lib.php", APP_DIR) is None:
                self._send(200, "Zeroboard directory not found")
                return
            out = include(zb + "_head.php", rel, 70, APP_DIR, silent=True)
            self._send(200, out)
        elif rel == "/include/write.php":
            if not vuln("write"):
                self._send(200, "")  # _zb_lib_included not defined: return
                return
            d = q.get("dir", "")
            if "://" in d and not PL4:
                d = "."
            out = include(d + "/write.php", rel, 16, APP_DIR + "/include")
            self._send(200, out)
        elif rel == "/include/print_category.php":
            if not vuln("category"):
                self._send(200, "")  # _zb_lib_included not defined: return
                return
            d = q.get("dir", "")
            out = ""
            if q.get("setup[use_category]"):
                out += include(d + "/category_head.php", rel, 12, APP_DIR + "/include")
                out += include(d + "/category_foot.php", rel, 20, APP_DIR + "/include")
            self._send(200, out)
        elif rel == "/skin/zero_vote/login.php":
            d = q.get("dir", "")
            if not vuln("vote") and ("://" in d or ".." in d):
                d = "./"
            out = include(d + "/value.php3", rel, 1, APP_DIR + "/skin/zero_vote")
            self._send(200, out + "<table border=0><tr><td>Login</td></tr></table>\n")
        elif rel == "/check_user_id.php":
            uid = q.get("user_id", "")
            if not (MODE == "vuln" and PL4):
                uid = html.escape(uid)
            self._send(200, PAGE_HEAD + "<!-- ZEROBOARD.COM -->\n<script>var id_ok = 0;</script>\n<p>" + uid + "</p>" + PAGE_TAIL)
        elif rel in ("/", "/zboard.php"):
            self._send(200, PAGE_HEAD + "<table><tr><td>board</td></tr></table>" + PAGE_TAIL)
        else:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
