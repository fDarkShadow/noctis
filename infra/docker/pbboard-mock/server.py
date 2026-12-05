#!/usr/bin/env python3
"""PBBoard CMS mock — registration e-mail check (index.php?page=register&checkemail=1).

PBBOARD_MODE:
  vuln        3.0.1 (13/09/2014) CheckEmail regex, e-mail concatenated into
              SELECT * FROM pbb_member WHERE email='<email>' (one admin member)
  vuln_error  same, but the member table is empty: the true/false differential
              cannot show, only the MySQL syntax error does (QoD 75 branch)
  patched     3.0.2 CheckEmail: quotes and SQL characters refused

All modes model common.php: every GET opens a PHP session (PHPSESSID, then a
PowerBB_style cookie, so PHPSESSID is not the last Set-Cookie); a POST without a
known session gets an empty reply, and a POST whose Referer host differs from
the Host header gets "No direct script access allowed".
"""
import os
import re
import secrets
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("PBBOARD_MODE", "patched")
VULN = MODE in ("vuln", "vuln_error")
MEMBERS = [] if MODE == "vuln_error" else ["admin@example.com"]

OLD_RE = re.compile(
    r"^[a-z0-9.!#$%&'*+-/=?^_`{|}~]+@([0-9.]+|([^\s'\"<>@,;]+\.+[a-z]{2,6}))$",
    re.I | re.S,
)
BAD = set("\"'><*%$#+^&,~!{}()/")
SESSIONS = set()
BOOL_RE = re.compile(r"^'or/\*@\*/(\d+)=(\d+)#")

PAGE = ('<html><head><title>PBBoard</title></head><body>forum'
        '<div id="copyright">Powered by <a target="_blank" '
        'href="https://www.pbboard.info">PBBoard</a> &copy;3.0.1</div></body></html>')


def check_email(e):
    if VULN:
        return bool(OLD_RE.match(e))
    if not re.match(r"^[^@]{1,64}@[^@]{1,255}$", e):
        return False
    return not any(c in BAD for c in e)


def red(msg):
    return ('<style type="text/css">.Ajaxwarning2 { color: #fff; }</style>'
            '<span class="Ajaxwarning2" align="center">%s</span>' % msg)


def green(msg):
    return ('<style type="text/css">.Ajaxwarning1 { color: #fff; }</style>'
            '<span class="Ajaxwarning1" align="center">%s</span>' % msg)


def db_error(email):
    q = "SELECT * FROM pbb_member WHERE email='%s'" % email
    near = email.split("'", 1)[1] + "'"
    return ("<html><body>Database error </div><div id='bodytext'> The database has "
            "encountered a problem.<br /> <hr /> </div><div id='erytext'>An error has "
            "occurred with databases<br />Query<textarea name=\"error\" class=\"message\">"
            "Error Number:1064\nError Message:\nYou have an error in your SQL syntax; "
            "check the manual that corresponds to your MySQL server version for the right "
            "syntax to use near '%s' at line 1\nError Query:%s</textarea></body>" % (near, q))


def member_lookup(email):
    """Returns True/False for the row count, or None on a SQL syntax error."""
    if "'" not in email:
        return email in MEMBERS
    m = BOOL_RE.match(email)
    if m:
        return bool(MEMBERS) and m.group(1) == m.group(2)
    return None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html; charset=utf-8", cookies=()):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        for c in cookies:
            self.send_header("Set-Cookie", c)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _route(self, form):
        u = urlsplit(self.path)
        if u.path != "/index.php":
            return self._send(404, "Not found", "text/plain")
        q = parse_qs(u.query)
        if q.get("page") == ["register"] and q.get("checkemail") == ["1"]:
            email = form.get("email", [""])[0].strip()
            if not check_email(email):
                return self._send(200, red("Please enter your correct email"))
            found = member_lookup(email)
            if found is None:
                return self._send(200, db_error(email))
            if found:
                return self._send(200, red("E-mail is registered, please type another"))
            return self._send(200, green("You can register this email"))
        return self._send(200, PAGE, cookies=getattr(self, "_cookies", ()))

    def do_GET(self):
        sid = secrets.token_hex(13)
        SESSIONS.add(sid)
        self._cookies = ("PHPSESSID=%s; path=/" % sid,
                         "PowerBB_style=1; expires=Thu, 01-Jan-2037 00:00:00 GMT")
        self._route({})

    def do_POST(self):
        jar = dict(p.strip().split("=", 1) for p in (self.headers.get("Cookie") or "").split(";")
                   if "=" in p)
        if jar.get("PHPSESSID") not in SESSIONS:
            return self._send(200, "")
        ref = (self.headers.get("Referer") or "").split("/")
        if len(ref) < 3 or ref[2] != (self.headers.get("Host") or ""):
            return self._send(200, "No direct script access allowed")
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode("latin-1") if n else ""
        self._route(parse_qs(raw, keep_blank_values=True))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
