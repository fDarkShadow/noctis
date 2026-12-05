#!/usr/bin/env python3
"""coturn 4.5.0.8 / 4.5.1.0 HTTPS admin portal mock (CVE-2018-4056).

Mirrors the real portal (checked against instrumentisto/coturn:4.5.0.8 and 4.5.1.0):
- the admin session lives on the TCP connection (keep-alive), and the FIRST request of
  a connection is treated as "initial input" and only gets the logon page;
- POST /logon looks the user up with
      select realm,password from admin_user where name='<uname>'
  built with snprintf (vuln), so ' union select '','<pw>'; -- yields a row
  (realm '', password <pw>) and the login succeeds when pwd == <pw>;
- an empty realm is a superuser: the home page shows "Set Admin Session Realm";
- COTURN_MODE=vuln_silent_reject: like vuln, but a rejected login gets no reply;
- patched (4.5.1.0) rejects usernames that fail its sanity check (quotes, spaces...).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("COTURN_MODE", "patched")
VULN_MODE = MODE in ("vuln", "vuln_silent_reject")
# vuln_silent_reject: a failed login gets no reply at all (connection kept open), to
# exercise the feed's fail-closed QoD 75 branch (control login unanswered).
SILENT_REJECT = MODE == "vuln_silent_reject"
SERVER = "Coturn-4.5.0.8 'dan Eider'" if VULN_MODE else "Coturn-4.5.1.0 'dan Eider'"

ADMIN_USERS = {"admin": ("", "S3cretAdm1n")}  # name -> (realm, password)
UNION_RE = re.compile(r"^\s*'\s*union\s+select\s+'([^']*)'\s*,\s*'([^']*)'\s*;\s*--.*$", re.I)
SAFE_NAME = re.compile(r"^[A-Za-z0-9_.@-]{1,32}$")

TOP = (
    "<!DOCTYPE html>\r\n<html>\r\n  <head>\r\n    <title>TURN Server (https admin connection)</title>\r\n"
    " <style> table, th, td { border: 1px solid black; border-collapse: collapse; text-align: left; padding: 5px;}"
    " table#msg th { color: red; background-color: white; } </style> </head>\r\n  <body>\r\n"
    "    <b>TURN Server</b><br><i>https admin connection</i><br>\r\n"
)
LOGON = (
    TOP + "<br><br>\r\n<form action=\"/logon\" method=\"POST\">\r\n"
    "  <fieldset><legend>Admin user information:</legend>  user name:<br><input required type=\"text\" name=\"uname\" value=\"\">"
    "<br>password:<br><input required type=\"password\" name=\"pwd\" value=\"\"><br><br><input type=\"submit\" value=\"Login\"></fieldset>\r\n"
    "</form>\r\n</body>\r\n</html>\r\n"
)


def home(login, realm):
    title = TOP.replace("<br>\r\n", "<br>\r\n admin user: <b><i>%s</i></b><br>\r\n" % login, 1)
    page = title + '<br><a href="/home?realm=%s">home page</a><br>\r\n<br><a href="/logout">logout</a><br>\r\n<br>\r\n' % realm
    page += '<form action="/home" method="POST">\r\n  <fieldset><legend>Actions:</legend>\r\n'
    page += '  Realm name: <input type="text" name="realm" value="%s"' % realm
    page += ('> <input type="submit" value="Set Admin Session Realm" >' if realm == "" else " disabled >")
    page += '<br><br><a href="/pc?realm=%s">Configuration Parameters</a></fieldset>\r\n</form>\r\n</body>\r\n</html>\r\n' % realm
    return page


def lookup(uname):
    """Emulates sqlite_get_admin_user(): returns (realm, password) or None."""
    if VULN_MODE:
        m = UNION_RE.match(uname)
        if m:
            return m.group(1), m.group(2)
        if "'" in uname:
            return None  # syntax error -> no row
    elif not SAFE_NAME.match(uname):
        return None  # 4.5.1.0 username sanity check
    return ADMIN_USERS.get(uname)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def setup(self):
        super().setup()
        self.started = False
        self.login = None
        self.realm = ""

    def _send(self, body):
        body = body.encode()
        self.send_response(200)
        self.send_header("Server", SERVER)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _form(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode(errors="replace") if n else ""
        if "?" in self.path:
            raw = self.path.split("?", 1)[1] + "&" + raw
        return {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()}

    def _handle(self):
        form = self._form()
        path = self.path.split("?", 1)[0]
        if not self.started:  # first request on the connection: "initial input"
            self.started = True
            return self._send(LOGON)
        if path == "/logout":
            self.login = None
            return self._send(LOGON)
        if path == "/logon" and self.login is None:
            uname, pwd = form.get("uname"), form.get("pwd")
            if uname is not None and pwd is not None:
                row = lookup(uname)
                if row is not None and row[1] == pwd:
                    self.login, self.realm = uname[:32], row[0]
                elif SILENT_REJECT:
                    return
        if self.login is None:
            return self._send(LOGON)
        return self._send(home(self.login, self.realm))

    def do_GET(self):
        self._handle()

    def do_POST(self):
        self._handle()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
