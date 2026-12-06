#!/usr/bin/env python3
# Mock for CVE-2010-2797 — CMS Made Simple 1.8 default_cms_lang local file inclusion.
#
# Real code (CMS Made Simple 1.8, svn tag version-1.8):
#   - admin/addbookmark.php sets $CMS_ADMIN_PAGE and requires include.php, which
#     loads the active modules BEFORE check_login(). On admin pages the
#     CMSModule constructor runs   $this->params[0]['help'] = lang('langparam');
#   - lang() -> cms_load_lang_realm('admin', admin/lang, 'admin.inc.php', 1, 1)
#     -> cms_current_language() -> cms_admin_current_language(), which takes
#     $_POST['default_cms_lang'] unchecked, then
#         $fn = admin/lang/ext/<lang>/admin.inc.php;
#         if (@file_exists($fn)) include($fn);
#   - check_login() then redirects to admin/login.php: with output already sent
#     (output_buffering off) redirect() prints a JavaScript/meta redirect page
#     (200); with output buffering on, header("Location") still works and the
#     buffered include output becomes the body of the 302.
# On PHP < 5.3.4 a NUL byte cuts the path before "/admin.inc.php" (include.php
# strips magic_quotes slashes again, so magic_quotes_gpc does not stop it), so
# "../" sequences reach any readable file and include() prints it as-is.
# 1.8.1 applies basename() and accepts only a language listed in the nls files.
#
# CMSMS_MODE
#   vuln    : the 1.8 code above on PHP < 5.3.4 (NUL byte cuts the path).
#   patched : 1.8.1 — basename() + known-language check, nothing is included.
#   blanket : a tarpit that prints /etc/passwd on every addbookmark.php request —
#             the feed's absent-file control must keep it from being reported.
#   honeypot: serves a fake /etc/passwd for any default_cms_lang ENDING in
#             etc/passwd — the control path (same ending) must keep it out.
# CMSMS_OS
#   linux (default) : /etc/passwd exists.
#   windows         : only c:/windows/win.ini exists.
#   windows-bootini : only c:/boot.ini exists — the feed's boot.ini fallback.
# CMSMS_DIR
#   path of the CMS Made Simple folder, default "" (web root); every other path 404s.
# CMSMS_OB
#   off (default) : output_buffering off — include output then a 200 JS redirect page.
#   on            : output_buffering on — 302 to login.php whose body is the output.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("CMSMS_MODE", "patched")
OS = os.environ.get("CMSMS_OS", "linux")
DIR = os.environ.get("CMSMS_DIR", "")
OB = os.environ.get("CMSMS_OB", "off") == "on"
SCRIPT = DIR + "/admin/addbookmark.php"
LOGIN = DIR + "/admin/login.php"
if OS.startswith("windows"):
    APP_DIR = "c:/inetpub/wwwroot" + DIR
else:
    APP_DIR = "/var/www/html" + DIR

LANGS = ["en_US", "de_DE", "fr_FR", "es_ES", "it_IT", "nl_NL"]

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
# The shipped language packs print nothing (PHP-only files).
for _l in LANGS[1:]:
    FILES[(APP_DIR + "/admin/lang/ext/" + _l + "/admin.inc.php").lower()
          if OS.startswith("windows") else
          APP_DIR + "/admin/lang/ext/" + _l + "/admin.inc.php"] = ""


def lookup(path):
    """file_exists() + include() of an absolute path. Returns the printed content
    ("" for a PHP-only file) or None when the file does not exist."""
    p = path.replace("\\", "/")
    if OS.startswith("windows"):
        low = p.lower()
        if low.startswith("c:"):
            low = low[2:]
        key = "c:" + posixpath.normpath("/" + low.lstrip("/"))
        return FILES.get(key)
    return FILES.get(posixpath.normpath("/" + p.lstrip("/")))


def redirect_page(host):
    to = "http://" + host + LOGIN
    return ('<script type="text/javascript">\n            <!--\n'
            '                location.replace("' + to + '");\n'
            '            // -->\n            </script>\n            <noscript>\n'
            '                <meta http-equiv="Refresh" content="0;URL=' + to + '">\n'
            '            </noscript>'), to


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle(self, form):
        path = urlsplit(self.path).path
        if path == LOGIN:
            self._send(200, "<html><head><title>CMS Made Simple - Login</title></head>"
                            "<body><form method=\"post\" action=\"login.php\">"
                            "<input name=\"username\"><input name=\"password\" type=\"password\">"
                            "</form></body></html>")
            return
        if path != SCRIPT:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        lang = None
        for k, v in form:
            if k == "default_cms_lang":
                lang = v
        out = ""
        if MODE == "blanket":
            out = PASSWD
        elif MODE == "honeypot":
            if lang is not None and lang.split("\0")[0].endswith("etc/passwd"):
                out = PASSWD
        elif lang:
            if MODE == "vuln":
                # PHP < 5.3.4: the C string ends at the NUL byte.
                fn = (APP_DIR + "/admin/lang/ext/" + lang + "/admin.inc.php").split("\0")[0]
                if lang != "en_US":
                    out = lookup(fn) or ""
            else:
                tmp = posixpath.basename(lang.replace("\\", "/"))
                if tmp in LANGS and tmp != "en_US":
                    out = lookup(APP_DIR + "/admin/lang/ext/" + tmp + "/admin.inc.php") or ""
        # check_login(): no session -> redirect to login.php
        host = self.headers.get("Host", "localhost")
        page, to = redirect_page(host)
        if out and not OB:
            # headers already sent by the include output -> JS redirect page
            self._send(200, out + page)
        else:
            self._send(302, out, extra={"Location": to})

    def do_GET(self):
        # the sink reads $_POST only
        self._handle([])

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length).decode("latin-1")
        self._handle(parse_qsl(raw, keep_blank_values=True, encoding="latin-1"))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
