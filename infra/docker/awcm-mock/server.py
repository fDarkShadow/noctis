#!/usr/bin/env python3
# Mock for CVE-2010-4810 — AWCM (AR Web Content Manager) 2.1 / 2.2 file inclusion.
#
# Real code (AWCM 2.1 final and 2.2 final, SourceForge "awcm", identical in both):
#   header.php (included first by index.php and every other front page):
#       print '<head><meta http-equiv="Content-Type" content="text/html; charset=utf-8" /></head>';
#       if(isset($_COOKIE['awcm_theme'])) { $theme_file = $_COOKIE['awcm_theme']; } else { ...db... }
#       if(isset($_COOKIE['awcm_lang']))  { $lang_file  = $_COOKIE['awcm_lang'];  } else { ...db... }
#       @include ("themes/$theme_file/settings.php");
#       include ("common.php");
#       @include ("languages/$lang_file");
#   includes/window_top.php:
#       @include ("themes/$theme_file/window_top.html");      (register_globals)
# The awcm_lang cookie has no suffix after it, so "../" reaches any readable
# file on every PHP version; theme_file needs a NUL byte to cut the suffix
# (PHP < 5.3.4, magic_quotes_gpc off) and register_globals for window_top.php.
# PHP resolves the "../" lexically, so missing directories in between don't matter.
#
# AWCM_MODE
#   vuln       : both sinks above, on PHP < 5.3.4 with register_globals on.
#   cookie-only: PHP >= 5.3.4 with register_globals off — window_top.php
#                includes nothing; the awcm_lang cookie still works.
#   query-only : site not installed (no database) — header.php stops with
#                AWCM's database error before any include, window_top.php works.
#   patched    : hardened install — cookie values reduced to a known language /
#                theme name, PHP >= 5.3.4, register_globals off (AWCM itself was
#                never fixed upstream).
#   blanket    : a tarpit printing /etc/passwd on every request — the feed's
#                absent-file control must keep it from being reported.
#   honeypot   : a fake /etc/passwd for any cookie / theme_file value ENDING in
#                etc/passwd — the control path, which ends the same way, must
#                keep it from being reported.
# AWCM_OS
#   linux (default) : /etc/passwd exists.
#   windows         : only c:/windows/win.ini exists.
# AWCM_DIR
#   path of the AWCM folder, default "/awcm"; every other path answers 404.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from http.cookies import SimpleCookie
from urllib.parse import parse_qsl, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("AWCM_MODE", "patched")
OS = os.environ.get("AWCM_OS", "linux")
DIR = os.environ.get("AWCM_DIR", "/awcm")
if OS == "windows":
    APP_DIR = "c:/inetpub/wwwroot" + DIR
else:
    APP_DIR = "/var/www/html" + DIR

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
FILES = {"c:/windows/win.ini": WIN_INI} if OS == "windows" else {"/etc/passwd": PASSWD}
# Shipped language and theme files (PHP only, print nothing).
APP_FILES = {
    "languages/arabic.php": "",
    "languages/english.php": "",
    "themes/default/settings.php": "",
    "themes/default/window_top.html": "<table class=\"window_top\"><tr><td>",
}
LANGS = ("arabic.php", "english.php")
THEMES = ("default", "nice_blue", "nice_motorcycle")

HEAD = '<head><meta http-equiv="Content-Type" content="text/html; charset=utf-8" /></head>'
PAGE = (
    '\n<html dir="rtl">\n<link rel="stylesheet" href="themes/default/css.css"  type="text/css">\n'
    "<title>AWCM - Home</title>\n<body>\n<div class=\"main\">Welcome</div>\n"
    "<div class=\"footer\">Powered by AWCM v2.2</div>\n</body>\n</html>\n"
)
DB_ERROR = (
    'AWCM failed in connecting to the database <span style="color:#ff0000;">[ Error:001 ]</span>'
)


def lookup(rel, from_dir):
    """include() of a relative path from from_dir (PHP resolves ../ lexically).
    Returns the printed content or None."""
    p = rel.replace("\\", "/")
    for k, v in APP_FILES.items():
        if posixpath.normpath(p) == k:
            return v
    if OS == "windows":
        key = "c:" + posixpath.normpath("/" + (from_dir[2:] + "/" + p).lower().lstrip("/"))
    else:
        key = posixpath.normpath("/" + (from_dir + "/" + p).lstrip("/"))
    return FILES.get(key)


def nul_cut(path, old_php):
    """PHP < 5.3.4 cuts the C string at a NUL byte; later versions refuse the path."""
    if "\0" not in path:
        return path
    return path.split("\0")[0] if old_php else None


def include(path, from_dir, old_php):
    path = nul_cut(path, old_php)
    if path is None:
        return None
    return lookup(path, from_dir)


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

    def _cookies(self):
        c = SimpleCookie()
        try:
            c.load(self.headers.get("Cookie", ""))
        except Exception:
            return {}
        # PHP url-decodes cookie values ($_COOKIE).
        return {k: unquote(m.value) for k, m in c.items()}

    def do_GET(self):
        parts = urlsplit(self.path)
        query = dict(parse_qsl(parts.query, keep_blank_values=True))
        cookies = self._cookies()
        index = DIR + "/index.php"
        window_top = DIR + "/includes/window_top.php"
        if parts.path not in (index, DIR + "/", window_top) and not (
            DIR == "" and parts.path == "/"
        ):
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        is_window_top = parts.path == window_top

        if MODE == "blanket":
            self._send(200, HEAD + PASSWD + PAGE)
            return
        if MODE == "honeypot":
            v = query.get("theme_file", "") if is_window_top else cookies.get("awcm_lang", "")
            fake = PASSWD if v.split("\0")[0].endswith("etc/passwd") else ""
            self._send(200, (fake if is_window_top else HEAD + fake + PAGE))
            return

        old_php = MODE in ("vuln", "query-only")
        if is_window_top:
            out = ""
            if old_php:  # register_globals on
                theme = query.get("theme_file", "")
                if theme:
                    out = include("themes/%s/window_top.html" % theme,
                                  APP_DIR + "/includes", True) or ""
            self._send(200, out)
            return

        # index.php -> header.php
        if MODE == "query-only":
            self._send(200, DB_ERROR)
            return
        theme = cookies.get("awcm_theme", "default")
        lang = cookies.get("awcm_lang", "arabic.php")
        if MODE == "patched":
            theme = theme if theme in THEMES else "default"
            lang = lang if lang in LANGS else "arabic.php"
        body = HEAD
        body += include("themes/%s/settings.php" % theme, APP_DIR, old_php) or ""
        content = include("languages/%s" % lang, APP_DIR, old_php)
        if content is None:
            shown = lang.split("\0")[0]
            body += (
                "<br />\n<b>Warning</b>:  include(languages/%s) [function.include]: failed to "
                "open stream: No such file or directory in <b>%s/header.php</b> on line "
                "<b>47</b><br />\n" % (shown, APP_DIR)
            )
        else:
            body += content
        self._send(200, body + PAGE)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
