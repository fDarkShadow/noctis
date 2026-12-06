#!/usr/bin/env python3
"""iBill password management CGI (ibillpm.pl) mock — CVE-2001-0839.

The CGI answers iBill's form POSTs (authpwd, reqtype, username, password,
submit) with HTTP 200 and a bare numeric code: 501 authentication failed,
502 invalid request type, 201-203 success (codes from the 2001 Bugtraq
advisory / EDB-21129). The password is checked first, then the request type.

IBILL_MODE=vuln     authpwd = MASTER_ACCOUNT + "qk" (iBill's weak default)
IBILL_MODE=patched  authpwd = a long random string (password changed)
IBILL_NO_ACCOUNT=1  the signup page does not publish the account number
"""
import os
import secrets
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

VULN_MODE = os.environ.get("IBILL_MODE", "patched") == "vuln"
NO_ACCOUNT = os.environ.get("IBILL_NO_ACCOUNT", "") == "1"
MASTER_ACCOUNT = "123456"
AUTHPWD = MASTER_ACCOUNT + "qk" if VULN_MODE else secrets.token_hex(16)
MEMBERS = {"member1": "x"}

SIGNUP = """<html><head><title>Join now</title></head><body>
<h1>Members area - join</h1>
<form method="POST" action="https://secure.ibill.com/cgi-win/ccard/rscard.exe">
<input type="hidden" name="reqtype" value="secure">
{account}
<input type="text" name="username"> <input type="submit" value="Join">
</form></body></html>
"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path in ("/", "/join.html"):
            acct = "" if NO_ACCOUNT else \
                '<input type="hidden" name="account" value="%s-500">' % MASTER_ACCOUNT
            self._send(200, SIGNUP.format(account=acct), "text/html")
        elif path == "/cgi-bin/ibillpm.pl":
            # A GET carries no form: authentication fails.
            self._send(200, "501\n")
        else:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>", "text/html")

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        length = int(self.headers.get("Content-Length") or 0)
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode("latin-1"),
                                             keep_blank_values=True).items()}
        if path != "/cgi-bin/ibillpm.pl":
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>", "text/html")
            return
        if form.get("authpwd") != AUTHPWD:
            self._send(200, "501\n")
            return
        reqtype = form.get("reqtype")
        user = form.get("username", "")
        if reqtype not in ("add", "delete", "chgpwd"):
            self._send(200, "502\n")
        elif not user:
            self._send(200, "507\n")
        elif reqtype == "add":
            if user in MEMBERS:
                self._send(200, "505\n")
            else:
                MEMBERS[user] = form.get("password", "")
                self._send(200, "201\n")
        elif user not in MEMBERS:
            self._send(200, "506\n")
        elif reqtype == "delete":
            del MEMBERS[user]
            self._send(200, "202\n")
        else:
            MEMBERS[user] = form.get("password", "")
            self._send(200, "203\n")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
