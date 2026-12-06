#!/usr/bin/env python3
"""D-Link DIR-825 router mock — CVE-2019-9123 (empty default password of the
web accounts "Admin" and "User", /cgi-bin/webproc login).

GET /cgi-bin/webproc serves the login page with a fresh `var G_SysToken` and
the `sessionid` / `xxid` cookies. POST /cgi-bin/webproc with obj-action=auth
and :action=login checks :username / :password, the token and the session;
a good login answers `Set-Cookie: auth=ok`, a bad one `auth=nok` and the
error page.

DIR825_MODE=vuln     Admin and User have an empty password.
DIR825_MODE=useronly only User has an empty password; Admin has one set (the
                     account NVD names) — found on the second account.
DIR825_MODE=ctldrop  Admin has an empty password, and a login with any other
                     password gets no reply (connection closed) — the feed
                     reports at QoD 75 (control unanswered).
DIR825_MODE=othermodel  like vuln, but the login page names another router
                     built on the same webproc firmware — reported without
                     the CVE.
DIR825_MODE=anypass  every password is accepted (broken auth / honeypot) —
                     the feed's random-password control must drop it.
DIR825_MODE=patched  both accounts have a password set: the empty password is
                     refused.
"""
import os
import random
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, unquote_plus

from mocklib import serve

MODE = os.environ.get("DIR825_MODE", "patched")
ACCOUNTS = ("Admin", "User")
SET_PASSWORD = "Rt8!x2vQ"
SESSIONS = {}  # sessionid -> sys token

LOGIN = (
    "<html><head><title>D-LINK CORPORATION, INC | WIRELESS ROUTER | DIR-825</title>\n"
    "<script type=\"text/javascript\">\n"
    "var G_SysToken = \"%s\";\n"
    "var G_Error = \"%s\";\n"
    "</script></head><body>\n"
    "<form id=\"uiPostForm\" action=\"/cgi-bin/webproc\" method=\"post\">\n"
    "<input type=\"hidden\" name=\"getpage\" value=\"html/index.html\">\n"
    "<input type=\"hidden\" name=\"errorpage\" value=\"html/main.html\">\n"
    "<input type=\"hidden\" name=\"obj-action\" value=\"auth\">\n"
    "<select name=\":username\"><option>Admin</option><option>User</option></select>\n"
    "Password <input type=\"password\" name=\":password\">\n"
    "<input type=\"hidden\" name=\":action\" value=\"login\">\n"
    "</form></body></html>\n"
)
INDEX = (
    "<html><head><title>D-LINK CORPORATION, INC | WIRELESS ROUTER | DIR-825</title></head>"
    "<body><div id=\"menu\">Setup Advanced Maintenance Status Help</div>"
    "<a href=\"/cgi-bin/webproc?getpage=html/index.html&var:menu=status\">Device Info</a>"
    "<a href=\"javascript:uiLogout()\">Logout</a></body></html>\n"
)


def parse_form(raw):
    out = {}
    for part in raw.split("&"):
        k, _, v = part.partition("=")
        out.setdefault(unquote_plus(k), unquote_plus(v))
    return out


def parse_cookies(header):
    out = {}
    for part in (header or "").split(";"):
        k, _, v = part.strip().partition("=")
        if k:
            out[k] = v
    return out


class Handler(BaseHTTPRequestHandler):
    def version_string(self):
        return "mini_httpd/1.19 19dec2003"

    def log_message(self, *args):
        pass

    def _send(self, code, body, cookies=(), extra=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for c in cookies:
            self.send_header("Set-Cookie", c)
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _login_page(self, error=""):
        sid = "%08x" % random.getrandbits(32)
        token = str(random.randint(100000000, 999999999))
        SESSIONS[sid] = token
        page = LOGIN % (token, error)
        if MODE == "othermodel":
            page = page.replace("D-LINK CORPORATION, INC | WIRELESS ROUTER | DIR-825", "ZXHN H108N")
        self._send(200, page,
                   cookies=("sessionid=%s; path=/" % sid,
                            "xxid=%d; path=/" % random.randint(1000, 99999)))

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path in ("/", "/cgi-bin/webproc"):
            cookies = parse_cookies(self.headers.get("Cookie"))
            if cookies.get("auth") == "ok" and cookies.get("sessionid") in SESSIONS:
                self._send(200, INDEX)
                return
            self._login_page()
            return
        self._send(404, "<html><body>404 Not Found</body></html>\n")

    def _password_ok(self, user, password):
        if user not in ACCOUNTS:
            return False
        if MODE == "anypass":
            return True
        if MODE in ("vuln", "ctldrop", "othermodel"):
            return password == ""
        if MODE == "useronly":
            return password == "" if user == "User" else password == SET_PASSWORD
        return password == SET_PASSWORD

    def do_POST(self):
        url = urlsplit(self.path)
        if url.path != "/cgi-bin/webproc":
            self._send(404, "<html><body>404 Not Found</body></html>\n")
            return
        n = int(self.headers.get("Content-Length") or 0)
        form = parse_form(self.rfile.read(n).decode("latin-1"))
        cookies = parse_cookies(self.headers.get("Cookie"))
        if form.get("obj-action") != "auth" or form.get(":action") != "login":
            self._login_page()
            return
        sid = form.get(":sessionid", "")
        good_session = (sid in SESSIONS and cookies.get("sessionid") == sid
                        and form.get("var:sys_Token") == SESSIONS[sid])
        user = form.get(":username", "")
        if good_session and self._password_ok(user, form.get(":password", "")):
            # auth=ok is deliberately not the last Set-Cookie header.
            self._send(302, "", cookies=("auth=ok; path=/",
                                         "sys_UserName=%s; path=/" % user),
                       extra=(("Location", "/cgi-bin/webproc?getpage=html/index.html&var:menu=basic"),))
            return
        SESSIONS.pop(sid, None)
        if MODE == "ctldrop" and form.get(":password"):
            self.close_connection = True
            return
        self.send_response(200)
        self.send_header("Set-Cookie", "auth=nok; path=/")
        sid2 = "%08x" % random.getrandbits(32)
        token = str(random.randint(100000000, 999999999))
        SESSIONS[sid2] = token
        body = (LOGIN % (token, "Login failed: user name or password is incorrect")).encode()
        self.send_header("Set-Cookie", "sessionid=%s; path=/" % sid2)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
