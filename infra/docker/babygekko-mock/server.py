#!/usr/bin/env python3
# Mock for BabyGekko CMS — CVE-2012-5700 (login form username/password
# reflected XSS, fixed in 1.2.2f) and CVE-2012-5699 (index.php "app" local
# file inclusion with a NUL byte, fixed in 1.2.4). Advisory HTB23122.
#
# BABYGEKKO_MODE
#   vuln        : 1.2.2e on PHP < 5.3.4, magic_quotes_gpc off — the login form
#                 echoes username/password raw into value="..."; index.php
#                 includes "apps/<app>/<app>.class.php" cut at the first NUL.
#   v122f       : 1.2.2f — login form escaped (no XSS), file inclusion still there.
#   patched     : 1.2.4 — login form escaped, app restricted to installed apps.
#   blanket     : a tarpit that prints /etc/passwd on every index.php?app=
#                 request and escapes the form — the LFI feed's absent-file
#                 control must keep it from being reported.
#   singlequote : the form echoes the raw values inside a SINGLE-quoted
#                 attribute (not a breakout) — the XSS feed must stay clean.
#   other       : a non-BabyGekko PHP site with the same vulnerable behaviour
#                 but none of the product markers — both feeds must stay clean.
# BABYGEKKO_XSS_PATH
#   users (default) : the users login page (users/action/login) reflects.
#   index           : only the login box block posting to index.php reflects.
# BABYGEKKO_OS
#   linux (default) : /etc/passwd exists.
#   windows         : only c:/windows/win.ini exists.
#   windows-bootini : only c:/boot.ini exists.
# BABYGEKKO_DIR
#   install path, default "/gekkocms" (so the feeds' dir loop is exercised);
#   every other path answers 404.
import html
import os
import posixpath
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("BABYGEKKO_MODE", "patched")
XSS_PATH = os.environ.get("BABYGEKKO_XSS_PATH", "users")
OS = os.environ.get("BABYGEKKO_OS", "linux")
DIR = os.environ.get("BABYGEKKO_DIR", "/gekkocms")
DOCROOT = "/var/www" + DIR
PRODUCT = MODE != "other"
NAME = "BabyGekko" if PRODUCT else "SiteBuilder"

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "www-data:x:33:33:www-data:/var/www:/bin/sh\n"
)
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[files]\r\n"
BOOT_INI = (
    "[boot loader]\r\ntimeout=30\r\n"
    "default=multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS\r\n"
)
if OS == "windows":
    FILES = {"c:/windows/win.ini": WIN_INI}
elif OS == "windows-bootini":
    FILES = {"c:/boot.ini": BOOT_INI}
else:
    FILES = {"/etc/passwd": PASSWD}
APPS = ("html", "users", "blog", "contact")
CSRF = "5f2b7c9e0d1a"


def lookup(path):
    if OS.startswith("windows"):
        p = posixpath.normpath("/" + path.replace("\\", "/").lstrip("/"))
        return FILES.get("c:" + p.lower())
    p = path if path.startswith("/") else DOCROOT + "/" + path
    return FILES.get(posixpath.normpath(p))


def page(title, inner):
    footer = (
        '<div id="footer">Powered by <a href="http://www.babygekko.com">BabyGekko</a></div>'
        if PRODUCT else '<div id="footer">SiteBuilder</div>'
    )
    return (
        "<!DOCTYPE html>\n<html><head><title>%s</title></head><body>\n%s\n%s\n</body></html>\n"
        % (title, inner, footer)
    )


def login_form(action, user="", pw=""):
    if MODE == "singlequote":
        u, p = user, pw
        return (
            '<form method="post" action="%s" enctype="multipart/form-data">\n'
            "<input name='username' type='text' value='%s' />\n"
            "<input name='password' type='password' value='%s' />\n"
            '<input name="_csrftoken" type="hidden" value="%s" />\n'
            '<input type="submit" name="submit" value="Submit" /></form>'
            % (action, u, p, CSRF)
        )
    return (
        '<form method="post" action="%s" enctype="multipart/form-data">\n'
        '<input name="username" type="text" value="%s" />\n'
        '<input name="password" type="password" value="%s" />\n'
        '<input name="%s" type="hidden" value="%s" />\n'
        '<input type="submit" name="submit" value="Submit" /></form>'
        % (action, user, pw, "_csrftoken" if PRODUCT else "token", CSRF)
    )


def multipart_fields(ctype, body):
    m = re.search(r"boundary=([^;]+)", ctype or "")
    out = {}
    if not m:
        for k, v in parse_qsl(body.decode("latin-1"), keep_blank_values=True):
            out[k] = v
        return out
    b = "--" + m.group(1).strip().strip('"')
    for part in body.decode("latin-1").split(b):
        if "\r\n\r\n" not in part:
            continue
        head, val = part.split("\r\n\r\n", 1)
        nm = re.search(r'name="([^"]*)"', head)
        if nm:
            out[nm.group(1)] = val[:-2] if val.endswith("\r\n") else val
    return out


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", cookie=False):
        if isinstance(body, str):
            body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        if cookie:
            self.send_header("Set-Cookie", "PHPSESSID=8d3k2l1m0n9b8v7c6x5z4a3s2d; path=/")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _reflect(self, where, fields):
        user = fields.get("username", "")
        pw = fields.get("password", "")
        raw = MODE in ("vuln", "singlequote", "other") and XSS_PATH == where
        if not raw:
            user, pw = html.escape(user, quote=True), html.escape(pw, quote=True)
        return user, pw

    def _handle(self, fields):
        parts = urlsplit(self.path)
        path = parts.path
        q = dict(parse_qsl(parts.query, keep_blank_values=True))
        if not path.startswith(DIR + "/") and path != DIR:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        sub = path[len(DIR):]
        if sub == "/admin/index.php":
            title = "Gekko CMS Administration" if PRODUCT else "Administration"
            self._send(200, page(title, "<h1>%s</h1>\n%s" % (title, login_form(DIR + "/admin/index.php"))))
            return
        if sub == "/users/action/login":
            u, p = self._reflect("users", fields) if self.command == "POST" else ("", "")
            msg = "<p class=\"error\">Invalid username or password</p>\n" if self.command == "POST" else ""
            self._send(200, page("Login", msg + login_form(DIR + "/users/action/login", u, p)), cookie=True)
            return
        if sub in ("/", "/index.php"):
            app = q.get("app")
            if app is not None and app not in APPS:
                if MODE == "blanket":
                    self._send(200, PASSWD)
                    return
                if MODE in ("vuln", "v122f", "other", "singlequote"):
                    target = "apps/%s/%s.class.php" % (app, app)
                    target = target.split("\0", 1)[0]
                    content = lookup(target)
                    if content is not None:
                        self._send(200, content)
                    else:
                        self._send(200, "<br />\n<b>Warning</b>:  include(%s) [function.include]: failed to open stream: "
                                   "No such file or directory in <b>%s/index.php</b> on line <b>41</b><br />\n"
                                   % (html.escape(target), DOCROOT))
                    return
                app = None  # 1.2.4: unknown app -> home page
            u, p = self._reflect("index", fields) if self.command == "POST" else ("", "")
            self._send(200, page("Home", "<div class=\"loginbox\">%s</div>" % login_form(DIR + "/index.php", u, p)), cookie=True)
            return
        self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")

    def do_GET(self):
        self._handle({})

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length)
        self._handle(multipart_fields(self.headers.get("Content-Type"), body))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
