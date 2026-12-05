#!/usr/bin/env python3
# Mock for CVE-2014-2846 — WD Arkeia Virtual Appliance (AVA) web interface,
# "lang" cookie path traversal / local file inclusion.
#
# The appliance web UI (/opt/arkeia/wui/htdocs/index.php, PHP 5.3 on CentOS 6)
# passes the "lang" cookie to include() after removing "../" only once, so
# "..././" turns back into "../", and a URL-encoded NUL ("%00", decoded by
# PHP's cookie parser) cuts the appended suffix. The included file is printed
# before the JSON reply of /login/doLogin (SEC Consult SA-20140423-0 sample:
# /etc/passwd lines, then {"local":{"STATUS":["0"],"MESSAGE":["Error code 4,
# Bad password or login"]...}}). Fixed in Arkeia 10.2.9.
#
# ARKEIA_MODE
#   vuln    : the cookie is filtered once and included as one path component
#             under htdocs (PHP resolves ".." lexically, so "x_aaa../.." just
#             collapses: the advisory's 6 "..././" reach / from htdocs, which
#             fixes the depth), NUL cuts the suffix.
#   patched : the cookie must be a known language code, else "en" is used.
#   blanket : a tarpit that prints /etc/passwd before every doLogin reply —
#             the feed's absent-file control must keep it from being reported.
#   foreign : the same include flaw in an application that is not Arkeia (no
#             Arkeia JSON reply) — the feed must not attribute the CVE to it.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote_to_bytes

from mocklib import serve

MODE = os.environ.get("ARKEIA_MODE", "patched")
HTDOCS = "/opt/arkeia/wui/htdocs"

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "bin:x:1:1:bin:/bin:/sbin/nologin\n"
    "daemon:x:2:2:daemon:/sbin:/sbin/nologin\n"
    "apache:x:48:48:Apache:/var/www:/sbin/nologin\n"
)
FILES = {
    "/etc/passwd": PASSWD,
    HTDOCS + "/lang_en.php": "",
    HTDOCS + "/lang_fr.php": "",
}
LOGIN_JSON = '{"local":{"STATUS":["0"],"MESSAGE":["Error code 4, Bad password or login"]}}'
FOREIGN_JSON = '{"ok":false,"error":"invalid credentials"}'
INDEX = (
    "<!DOCTYPE html><html><head><title>Arkeia Appliance</title></head>"
    "<body><form action=\"/login/doLogin\" method=\"post\">"
    "<input name=\"username\"><input name=\"password\" type=\"password\">"
    "</form></body></html>"
)


def php_cookie(header, name):
    # PHP splits on ";" and urldecodes each value ("%00" -> NUL).
    for part in (header or "").split(";"):
        k, _, v = part.strip().partition("=")
        if k == name:
            return unquote_to_bytes(v.replace("+", " ")).decode("latin-1")
    return None


class Handler(BaseHTTPRequestHandler):
    sys_version = ""

    def version_string(self):
        return "Apache/2.2.15 (CentOS)"

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        if isinstance(body, str):
            body = body.encode("latin-1")
        self.send_response(code)
        self.send_header("X-Powered-By", "PHP/5.3.3")
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _included(self):
        lang = php_cookie(self.headers.get("Cookie"), "lang")
        if MODE == "blanket":
            return PASSWD
        if lang is None:
            lang = "en"
        if MODE in ("vuln", "foreign"):
            # Fault: "../" is removed once ("..././" -> "../"); the include
            # path is resolved lexically and NUL ends the C string.
            lang = lang.replace("../", "")
            path = (HTDOCS + "/lang_" + lang + ".php").split("\0")[0]
            path = posixpath.normpath(path)
        else:
            # Fix: only known language codes are accepted.
            if lang not in ("en", "fr"):
                lang = "en"
            path = HTDOCS + "/lang_" + lang + ".php"
        # A missing file is only a PHP warning (display_errors off): nothing.
        return FILES.get(path, "")

    def do_GET(self):
        if self.path in ("/", "/index.php"):
            self._send(200, self._included() + INDEX)
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        if self.path.split("?")[0] == "/login/doLogin":
            reply = FOREIGN_JSON if MODE == "foreign" else LOGIN_JSON
            self._send(200, self._included() + reply)
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
