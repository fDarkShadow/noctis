#!/usr/bin/env python3
r"""Dokeos 1.8.5 user_portal.php `include` local file inclusion mock (CVE-2008-3363).

Reproduces the Dokeos 1.8.5 code path (user_portal.php, Dokeos svn r15232):

    api_block_anonymous_users();          // login required
    ...
    if (!empty($_GET['include']) && !strstr($_GET['include'], '/')
        && strstr($_GET['include'], '.html'))
        include('./home/'.$_GET['include']);

on a Windows host: the filter rejects "/" but not "\", so "..\" leaves home\.
A login is a POST of login/password to any page (main/inc/local.inc.php): on
success it answers "Location: <web>/user_portal.php" WITHOUT exiting, so the
page itself still runs and prints in the same reply; on failure it answers
"Location: index.php?loginFailed=1&error=user_password_incorrect" and exits.
Every page carries the footer "Platform <a href="http://www.dokeos.com">Dokeos
<version></a>" and a dk_sid session cookie.

DOKEOS_MODE:
  vuln     the 1.8.5 filter; PHP < 5.3.4 cuts the path at a NUL byte
  mq       same, but magic_quotes_gpc on: "\" -> "\\" and NUL -> "\0", so the
           NUL-byte payloads fail and only a .html-component path works
  patched  the fix (preg_match('/^[a-zA-Z0-9_-]*\.html$/')) — 1.8.6
  blanket  every user_portal.php reply carries win.ini + boot.ini content
DOKEOS_FILES  win (windows\win.ini + boot.ini, default) | bootini (boot.ini only)
DOKEOS_OS     windows (default) | linux ("\" is a plain file-name character)
DOKEOS_DIR    install folder (default /dokeos)
DOKEOS_VERSION footer version (default 1.8.5, 1.8.6 when patched)
DOKEOS_SERVER  Server header (default Apache/2.2.8 (Win32) PHP/5.2.6)
DOKEOS_USER / DOKEOS_PASS  the one valid account
DOKEOS_PAGE_AFTER_LOGIN    Location after a good login (default user_portal.php)
A login name that does not exist gets no Location from local.inc.php; the page
then stops in api_not_allowed() with "Location: user_portal.php" and an empty
body (output buffering on), like an anonymous request.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("DOKEOS_MODE", "patched")
FILES = os.environ.get("DOKEOS_FILES", "win")
OS = os.environ.get("DOKEOS_OS", "windows")
DIR = os.environ.get("DOKEOS_DIR", "/dokeos").rstrip("/")
VERSION = os.environ.get("DOKEOS_VERSION", "1.8.6" if MODE == "patched" else "1.8.5")
SERVER = os.environ.get("DOKEOS_SERVER", "Apache/2.2.8 (Win32) PHP/5.2.6")
USER = os.environ.get("DOKEOS_USER", "student")
PASS = os.environ.get("DOKEOS_PASS", "noctis-dokeos-pw")
AFTER_LOGIN = os.environ.get("DOKEOS_PAGE_AFTER_LOGIN", "user_portal.php")

WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n[Mail]\r\nMAPI=1\r\n"
BOOT_INI = ("[boot loader]\r\ntimeout=30\r\ndefault=multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS\r\n"
            "[operating systems]\r\nmulti(0)disk(0)rdisk(0)partition(1)\\WINDOWS=\"Microsoft Windows XP Professional\" /fastdetect\r\n")

# C:\xampp\htdocs\dokeos\ — the web root holding home\
INSTALL = ["xampp", "htdocs", "dokeos"]
DISK = {"boot.ini": BOOT_INI}
if FILES == "win":
    DISK["windows\\win.ini"] = WIN_INI
HOME_FILES = ["home_top.html", "home_menu.html", "home_news.html", "home_notice.html", "faq.html"]
for f in HOME_FILES:
    DISK["\\".join(INSTALL + ["home", f])] = "<p>Dokeos home page block</p>"


def resolve(rel):
    """Windows/PHP 5.2 path resolution of ./home/<rel>: "\\" and "/" are both
    separators, empty and "." components are skipped, ".." pops the previous
    component (it must exist when it is a file — every component here does)."""
    stack = INSTALL + ["home"]
    seps = rel.replace("/", "\\") if OS == "windows" else rel.replace("\\", "\x01")
    for comp in seps.split("\\"):
        if comp in ("", "."):
            continue
        if comp == "..":
            if stack:
                stack.pop()
            continue
        stack.append(comp)
    return "\\".join(stack).lower()


def include(inc):
    """Return the included file's content, or None (include warning)."""
    if MODE == "blanket":
        return WIN_INI + BOOT_INI
    if MODE == "patched":
        if not re.fullmatch(r"[a-zA-Z0-9_-]*\.html", inc):
            return None
    else:
        if "/" in inc or ".html" not in inc:
            return None
        if MODE == "mq":
            inc = inc.replace("\\", "\\\\").replace("\0", "\\0")
        inc = inc.split("\0", 1)[0]          # PHP < 5.3.4 C-string cut
    return {k.lower(): v for k, v in DISK.items()}.get(resolve(inc))


def page(title, content, logged=False):
    banner = ""
    if logged:
        banner = ("<form method=\"get\" action=\"http://localhost%s/index.php\" class=\"banner_links\" target=\"_top\">"
                  "<input type=\"hidden\" name=\"logout\" value=\"true\"/>"
                  "<input type=\"hidden\" name=\"uid\" value=\"2\"/></form>" % DIR)
    return ("<html><head><title>%s</title>"
            "<link href=\"http://www.dokeos.com\" rel=\"Copyright\" /></head><body>"
            "<div id=\"header\">Dokeos campus</div>%s<div class=\"maincontent\">%s</div>"
            "<div id=\"footer\">Platform <a href=\"http://www.dokeos.com\">Dokeos %s</a> &copy; 2008</div>"
            "</body></html>" % (title, banner, content, VERSION))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def version_string(self):
        return SERVER

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Set-Cookie", "dk_sid=0123456789abcdef0123456789abcdef; path=/")
        for k, v in (extra or []):
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle(self, form):
        u = urlsplit(self.path)
        q = parse_qs(u.query, keep_blank_values=True)
        path = u.path
        if path in (DIR + "/", DIR + "/index.php"):
            return self._send(200, page("My Organisation - My campus",
                                        "<form name=\"formLogin\" method=\"post\">login password</form>"))
        if path != DIR + "/user_portal.php":
            return self._send(404, "<html><body>Not Found</body></html>")
        logged = False
        extra = []
        if "login" in form and "password" in form:
            if form["login"][0] == USER and form["password"][0] == PASS:
                logged = True
                extra.append(("Location", "http://localhost%s/%s" % (DIR, AFTER_LOGIN)))
            elif form["login"][0] != USER:
                return self._send(302, "", extra=[("Location", "http://localhost%s/user_portal.php" % DIR)])
            else:
                return self._send(302, "", extra=[("Location", "http://localhost%s/index.php?loginFailed=1&error=user_password_incorrect" % DIR)])
        if not logged:
            return self._send(302, "", extra=[("Location", "http://localhost%s/user_portal.php" % DIR)])
        inc = q.get("include", [""])[0]
        body = None
        if inc:
            body = include(inc)
        if body is None:
            body = "<div id=\"courses\">My courses</div>"
            if inc:
                body = "<b>Warning</b>: include(./home/...) failed to open stream" + body
        return self._send(302 if extra else 200, page("My courses", body, True), extra=extra)

    def do_GET(self):
        self._handle({})

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(n).decode("latin-1"), keep_blank_values=True)
        self._handle(form)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
