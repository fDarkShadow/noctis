#!/usr/bin/env python3
"""Acora CMS admin login mock — reflected XSS (CVE-2013-4722).

Environment:
  ACORA_MODE   vuln | patched (default)
                 vuln:    username is echoed raw into the page
                 patched: username is HTML-escaped
  ACORA_DIR    install path ("" = web root, or "/AcoraCMS")
  ACORA_PAGE   default | reflector
                 reflector: not Acora CMS — a generic page that echoes the
                 query value raw (no Acora banner); every .aspx page also
                 redirects any l=http... URL (generic redirector)

ACORA_COOKIE=1 (CVE-2013-4724): the login page also sets ASPSESSIONID... (HttpOnly only in patched mode) and lang (always HttpOnly).

track.aspx (CVE-2013-4723 open redirect, CVE-2013-4728 path disclosure; the
CVE records give no source, the error wording is reconstructed):
  vuln:    l=http... -> 302 to that URL; l=.. -> 500 "Could not find a part of
           the path 'C:\\Inetpub\\wwwroot\\cm3\\tracking\\..'"
  patched: only site-relative redirects; l=.. -> 400 without a path

Admin/top.aspx (CVE-2013-4727; the CVE record gives no reply, the page is reconstructed):
  vuln:    200 with the administration top frame, no session needed
  patched: 302 to Admin/login/default.asp
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("ACORA_MODE", "patched")
DIR = os.environ.get("ACORA_DIR", "").rstrip("/")
PAGE = os.environ.get("ACORA_PAGE", "default")
# CVE-2013-4724: 1 = the login page sets a session cookie plus a second cookie; vuln omits HttpOnly on the session cookie
COOKIE = os.environ.get("ACORA_COOKIE", "") == "1"
# CVE-2013-4726: 1 + patched = the login form carries a hidden anti-forgery token field
TOKEN = os.environ.get("ACORA_TOKEN", "") == "1" and os.environ.get("ACORA_MODE", "patched") != "vuln"


def login_page(user):
    val = user if MODE == "vuln" else html.escape(user, quote=True)
    return ('<html><head><title>Acora CMS</title></head><body>'
            '<div class="hdr">Welcome to the Acora CMS web-based administration</div>'
            '<div class="msg">Login failed for %s</div>'
            '<form method="post">%s<input name="username"><input type="password" name="password"></form>'
            '<p>&copy; cm3 Acora CMS</p></body></html>' % (val, '<input type="hidden" name="csrf_token" value="a1b2c3">' if TOKEN else ''))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        for v in getattr(self, "_cookies", []):
            self.send_header("Set-Cookie", v)
        self.end_headers()
        self.wfile.write(body)

    def _track(self, link):
        if MODE == "vuln":
            if ".." in link:
                self._send(500, "<html><body><h2>Server Error in '/' Application.</h2>"
                           "System.IO.DirectoryNotFoundException: Could not find a part of the path "
                           "'C:\\Inetpub\\wwwroot\\cm3\\tracking\\..'.</body></html>")
            elif link.startswith("http"):
                self._send(302, "", extra={"Location": link})
            else:
                self._send(200, "<html><body>tracked</body></html>")
        elif ".." in link:
            self._send(400, "<html><body>Bad request</body></html>")
        elif link.startswith("/") and not link.startswith("//"):
            self._send(302, "", extra={"Location": link})
        else:
            self._send(200, "<html><body>tracked</body></html>")

    def do_GET(self):
        u = urlsplit(self.path)
        q = parse_qs(u.query)
        user = q.get("username", [""])[0]
        link = q.get("l", [""])[0]
        if PAGE == "reflector" and u.path.lower().endswith(".aspx"):
            if link.startswith("http"):
                self._send(302, "", extra={"Location": link})
            else:
                self._send(200, "<html><body>%s</body></html>" % link)
            return
        if PAGE != "reflector" and u.path.lower() == DIR.lower() + "/track.aspx":
            self._track(link)
            return
        if PAGE != "reflector" and u.path.lower() == DIR.lower() + "/admin/top.aspx":
            if MODE == "vuln":
                self._send(200, "<html><body><div class=\"top\">Acora CMS administration - site: example, "
                           "user: admin, build 6.0.6/1a</div></body></html>")
            else:
                self._send(302, "", extra={"Location": DIR + "/Admin/login/default.asp"})
            return
        if u.path == DIR + "/Admin/login/default.asp":
            if PAGE == "reflector":
                self._send(200, "<html><head><title>Echo</title></head><body>%s</body></html>" % user)
            else:
                if COOKIE:
                    flag = "" if MODE == "vuln" else "; HttpOnly"
                    self._cookies = ["ASPSESSIONIDAQRQTDCC=ABCDEFGHIJKLMNOP; path=/" + flag, "lang=en; path=/; HttpOnly"]
                self._send(200, login_page(user))
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
