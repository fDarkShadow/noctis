#!/usr/bin/env python3
# Mock for CVE-2008-7064 — Quicksilver Forums <= 1.4.2 "lang" local file
# inclusion (Windows servers).
#
# Every Quicksilver Forums page (index.php) loads its language pack through
# global.php get_lang() (advisory: exploit-db 7217):
#     if (isset($this->get['lang'])) $lang = $this->get['lang'];
#     if (strstr($lang, '/') || !file_exists($path . 'languages/' . $lang . '.php'))
#         $lang = 'en';
#     include $path . 'languages/' . $lang . '.php';
#     $obj = new $lang();
# Only "/" is refused, so on Windows "..\" leaves the languages folder. On PHP
# < 5.3.4 a NUL byte (%00) cuts the ".php" suffix off both file_exists() and
# include, so any readable file is included and printed (a file without PHP
# tags is printed as-is). Whatever was included, "new $lang()" then dies with
# "Fatal error: Class '<lang>' not found" because the traversal string is no
# class name. The fixed code (later releases) also refuses "\\".
#
# QSF_MODE
#   vuln     : the code above.
#   patched  : the fixed check — any "\\" or "/" falls back to "en".
#   blanket  : a tarpit printing win.ini on every page — the feed's absent-file
#              control must keep it from being reported.
#   honeypot : prints a fake win.ini whenever lang ENDS with windows\win.ini
#              (whatever comes before) — the control path, which ends the same
#              way, must keep it from being reported.
# QSF_OS          windows (default) | linux (backslash is a file-name character,
#                 so the traversal never resolves: not vulnerable).
# QSF_PHP         52 (default, NUL cuts paths) | 53 (>= 5.3.4, NUL refused).
# QSF_DISPLAY_ERRORS  on (default) | off (fatal error leaves an empty 500 reply).
# QSF_DIR         forum folder, default "/quicksilver"; other paths answer 404.
# QSF_REQUIRE_A   1 = later-release routing: a query string without "a" is a
#                 bogus request and answers 404 (default 0, 1.4.2 behaviour).
# QSF_PAGE_EXTRA  text added to the board page (e.g. a topic titled "[fonts]").
import ntpath
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("QSF_MODE", "patched")
OS = os.environ.get("QSF_OS", "windows")
PHP = os.environ.get("QSF_PHP", "52")
DISPLAY_ERRORS = os.environ.get("QSF_DISPLAY_ERRORS", "on") == "on"
DIR = os.environ.get("QSF_DIR", "/quicksilver")
REQUIRE_A = os.environ.get("QSF_REQUIRE_A", "0") == "1"
PAGE_EXTRA = os.environ.get("QSF_PAGE_EXTRA", "")

APP_DIR = "c:\\inetpub\\wwwroot" + DIR.replace("/", "\\")
WIN_INI = (
    "; for 16-bit app support\r\n"
    "[fonts]\r\n"
    "[extensions]\r\n"
    "[mci extensions]\r\n"
    "[files]\r\n"
    "[Mail]\r\n"
    "MAPI=1\r\n"
)
LANG_PACKS = ("en", "de", "fr")
FILES = {"c:\\windows\\win.ini": WIN_INI}
for code in LANG_PACKS:
    FILES[ntpath.join(APP_DIR, "languages", code + ".php").lower()] = "<?php class %s {} ?>" % code


def page(lang):
    return (
        "<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0 Transitional//EN\">\n"
        "<html><head><title>Quicksilver Forums</title></head><body>\n"
        "<div class='header'>Board index</div>\n"
        "<div class='lang'>language: %s</div>\n"
        "<div class='topics'>%s</div>\n"
        "<div class='copyright'>Powered by <a href=\"http://www.quicksilverforums.com/\">"
        "Quicksilver Forums</a> 1.4.2 &copy; 2005-2008 The Quicksilver Forums Development Team"
        " -- Based on MercuryBoard</div>\n</body></html>\n" % (lang, PAGE_EXTRA)
    )


def resolve(lang):
    """Return the included file's content, or None when file_exists() fails."""
    rel = "languages/" + lang + ".php"
    if "\x00" in rel:
        if PHP != "52":
            return None  # PHP >= 5.3.4 refuses paths holding a NUL byte
        rel = rel.split("\x00", 1)[0]
    if OS != "windows":
        # "\" is an ordinary character on Linux: only plain names resolve.
        return FILES.get(ntpath.join(APP_DIR, rel.replace("/", "\\")).lower()) if "\\" not in rel else None
    full = ntpath.normpath(ntpath.join(APP_DIR, rel.replace("/", "\\")))
    return FILES.get(full.lower())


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
        url = urlsplit(self.path)
        if url.path not in (DIR + "/", DIR + "/index.php"):
            self._send(404, "<h1>Not Found</h1>")
            return
        params = dict(parse_qsl(url.query, keep_blank_values=True, encoding="latin-1"))
        lang = params.get("lang", "en")
        status = 404 if REQUIRE_A and url.query and "a" not in params else 200
        if MODE == "blanket":
            self._send(200, WIN_INI + page("en"))
            return
        if MODE == "honeypot":
            if lang.lower().split("\x00", 1)[0].endswith("windows\\win.ini"):
                self._send(200, WIN_INI + page("en"))
            else:
                self._send(200, page("en"))
            return
        if MODE == "patched" and ("\\" in lang or "/" in lang):
            lang = "en"
        if "/" in lang:
            lang = "en"
        content = resolve(lang)
        if content is None:
            lang = "en"
            content = resolve(lang)
        out = ""
        if not content.startswith("<?php"):
            out += content  # a file without PHP tags is printed as-is
        if lang in LANG_PACKS:
            self._send(status, out + page(lang))
            return
        # new $lang() — the traversal string is no class name: fatal error.
        if DISPLAY_ERRORS:
            shown = lang.split("\x00", 1)[0] if PHP == "52" else lang
            out += ("<br />\n<b>Fatal error</b>:  Class '%s' not found in %s\\global.php"
                    " on line 330<br />\n" % (shown, APP_DIR))
            self._send(200, out)  # output was sent: PHP keeps the 200
        else:
            # display_errors off: PHP answers a fatal error with an empty 500
            # (no output was sent yet) or with what was printed before it.
            self._send(200 if out else 500, out)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
