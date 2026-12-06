#!/usr/bin/env python3
# Mock for CVE-2009-4626 — phpNagios 1.2.0 menu.php conf[lang] local file inclusion.
#
# phpNagios 1.2.0 (last release, SourceForge "phpnagios") menu.php starts with
#     include_once("lib/lang/".$conf['lang']."/menu.php");
# and otherwise only builds the $menu string (it prints nothing itself). When
# index.php includes it, conf/conf.php has set $conf first; requested DIRECTLY
# with register_globals on, $conf comes from the query string, so
# conf[lang]=<../ sequence> leaves lib/lang/, and on PHP < 5.3.4 (magic_quotes_gpc
# off) a NUL byte cuts the "/menu.php" suffix: any readable file is included
# and printed as-is. A failed include prints PHP's two warnings when
# display_errors is on.
#
# PHPNAGIOS_MODE
#   vuln    : register_globals on, PHP 5.2 (NUL byte cuts the path), errors shown.
#   newphp  : register_globals on, PHP >= 5.3.4 (NUL byte no longer cuts the path,
#             so no file comes back), errors shown — the include-warning branch.
#   silent  : as newphp with display_errors off — nothing can be proven (FN by design).
#   patched : register_globals off (PHP >= 5.4): $conf is undefined when menu.php
#             is requested directly, the query string never reaches the include.
#   blanket : a tarpit that prints /etc/passwd on every menu.php request — the
#             feed's absent-file control must keep it from being reported.
#   honeypot: serves a fake /etc/passwd for any conf[lang] ENDING in etc/passwd
#             (whatever the directories before it) — the control path, which ends
#             with the same file, must keep it from being reported.
# PHPNAGIOS_OS
#   linux (default) : /etc/passwd exists.
#   windows         : only c:/windows/win.ini exists.
#   windows-bootini : only c:/boot.ini exists — the feed's boot.ini fallback.
# PHPNAGIOS_DIR
#   path of the phpNagios folder, default "/phpNagios"; every other path answers 404.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("PHPNAGIOS_MODE", "patched")
OS = os.environ.get("PHPNAGIOS_OS", "linux")
DIR = os.environ.get("PHPNAGIOS_DIR", "/phpNagios")
if OS.startswith("windows"):
    APP_DIR = "c:/inetpub/wwwroot" + DIR
else:
    APP_DIR = "/var/www/html" + DIR

# Benign canned system files (no real secret; root's field is the shadow "x").
PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "www-data:x:33:33:www-data:/var/www:/bin/sh\n"
    "nagios:x:999:999::/usr/local/nagios:/bin/sh\n"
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
# The shipped language files print nothing (they only fill $lang).
LANG_FILES = {APP_DIR.lower() + "/lib/lang/en/menu.php", APP_DIR.lower() + "/lib/lang/de/menu.php"}

# index.php as shipped: conf.php sets conf[lang]=en, the page is the menu.
INDEX = (
    "<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 4.0 Transitional//EN\">\n"
    "<html>\n<head>\n\n        <title>phpNagios</title>\n"
    "        <link rel=\"stylesheet\" type=\"text/css\" href=\"theme/default/monitor.css\">\n"
    "        <meta name=\"author\"                     content=\"Gianni Carafa\">\n"
    "    </head>\n<body>\n\n<div id=\"left_outer\">\n\t<div id=\"left_inner\">\n"
    "            <table width=\"100%\" >\n"
    "                <tr>\n                    <td onclick=\"window.location.href='http://www.phpnagios.com';\">"
    "<img src=\"theme/default/images/Logo_colorated.jpg\" width=\"150\"></a></td>\n                </tr>\n"
    "                <tr>\n                    <td class=\"menu\" onclick=\"window.location.href='index.php';\">Home</a></td>\n"
    "                </tr>\n"
    "\t\t\t\t<tr>\n\t\t\t\t\t<td>Nagios Version : 3.0</td>\n\t\t\t\t</tr>\n"
    "\t\t\t\t<tr>\n\t\t\t\t\t<td>Username : no User</td>\n\t\t\t\t</tr>\n"
    "\t\t\t</table>\n\t</div>\n</div>\n\n<p>\n\n</body>\n</html>\n"
)


def lookup(path):
    """include_once() of path, relative to the phpNagios folder.
    Returns the printed content ("" for a PHP-only file) or None."""
    p = path.replace("\\", "/")
    if OS.startswith("windows"):
        low = p.lower()
        if low.startswith("c:"):
            full = low[2:]
        elif low.startswith("/"):
            full = low
        else:
            full = APP_DIR[2:].lower() + "/" + low
        key = "c:" + posixpath.normpath("/" + full.lstrip("/"))
    else:
        if not p.startswith("/"):
            p = APP_DIR + "/" + p
        key = posixpath.normpath("/" + p.lstrip("/"))
    if key.lower() in LANG_FILES:
        return ""
    return FILES.get(key)


def script_path():
    if OS.startswith("windows"):
        return APP_DIR.replace("/", "\\") + "\\menu.php"
    return APP_DIR + "/menu.php"


def warnings_php52(shown):
    s = script_path()
    return (
        "<br />\n<b>Warning</b>:  include_once(%s) [<a href='function.include-once'>"
        "function.include-once</a>]: failed to open stream: No such file or directory in "
        "<b>%s</b> on line <b>28</b><br />\n"
        "<br />\n<b>Warning</b>:  include_once() [<a href='function.include'>function.include</a>]: "
        "Failed opening '%s' for inclusion (include_path='.:/usr/share/php:/usr/share/pear') in "
        "<b>%s</b> on line <b>28</b><br />\n" % (shown, s, shown, s)
    )


def warnings_php8(shown, nul):
    s = script_path()
    out = ""
    if not nul:
        out += (
            "<br />\n<b>Warning</b>:  include_once(%s): Failed to open stream: No such file or "
            "directory in <b>%s</b> on line <b>28</b><br />\n" % (shown, s)
        )
    out += (
        "<br />\n<b>Warning</b>:  include_once(): Failed opening '%s' for inclusion "
        "(include_path='.:/usr/share/php') in <b>%s</b> on line <b>28</b><br />\n" % (shown, s)
    )
    return out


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
        if parts.path in (DIR + "/", DIR + "/index.php") or (DIR == "" and parts.path == "/"):
            self._send(200, INDEX)
            return
        if parts.path != DIR + "/menu.php":
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        lang = None
        for k, v in parse_qsl(parts.query, keep_blank_values=True):
            if k == "conf[lang]":
                lang = v
        if MODE == "blanket":
            self._send(200, PASSWD)
            return
        if MODE == "honeypot":
            body = PASSWD if (lang or "").split("\0")[0].endswith("etc/passwd") else ""
            self._send(200, body)
            return
        if MODE == "patched":
            # register_globals off: $conf is undefined, the query string is ignored.
            s = script_path()
            body = (
                "<br />\n<b>Warning</b>:  Undefined variable $conf in <b>%s</b> on line <b>28</b><br />\n"
                "<br />\n<b>Warning</b>:  Trying to access array offset on null in <b>%s</b> on line "
                "<b>28</b><br />\n" % (s, s)
            ) + warnings_php8("lib/lang//menu.php", False)
            self._send(200, body)
            return
        if lang is None:
            lang = ""
        path = "lib/lang/" + lang + "/menu.php"
        nul = "\0" in path
        cut = path.split("\0")[0]
        if MODE == "vuln":
            content = lookup(cut)
            if content is not None:
                self._send(200, content)
            else:
                self._send(200, warnings_php52(cut))
            return
        # newphp / silent: a path holding a NUL byte never opens.
        content = None if nul else lookup(path)
        if content is not None:
            self._send(200, content)
        elif MODE == "silent":
            self._send(200, "")
        else:
            self._send(200, warnings_php8(cut, nul))

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
