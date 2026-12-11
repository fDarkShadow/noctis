#!/usr/bin/env python3
"""vTiger CRM 6.0 mock — CVE-2014-2269 (unauthenticated password reset, ForgotPassword.php).

modules/Users/actions/ForgotPassword.php of vTiger CRM 6.0.0 (before Security
Patch 2) resets the password of the user named in the request without any
reset token:

    GET /modules/Users/actions/ForgotPassword.php?username=U&password=P&confirmPassword=P

For a user that does not exist nothing is changed; the page answers 200 with
the redirect-to-login stub (a "Loading .... " div and a script going to
index.php?module=Users&action=Login). The Security Patch 2 version validates
the request and answers a page telling the user to "please retry setting the
password" instead of the stub.

VTIGER_MODE:
  vuln      6.0.0 in the web root
  subdir    6.0.0 under /vtigercrm/
  patched   6.0.0 + Security Patch 2
  catchall  a server answering the stub for every path (control check)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("VTIGER_MODE", "patched")
PREFIX = "/vtigercrm" if MODE == "subdir" else ""
RESET_PATH = PREFIX + "/modules/Users/actions/ForgotPassword.php"

STUB = (
    '<html><head><title>vtiger CRM 6</title></head><body>'
    '<script type="text/javascript">'
    'window.location.href = "index.php?module=Users&action=Login";</script>'
    '<div class="loading">Loading .... </div></body></html>'
)
RETRY = (
    '<html><head><title>vtiger CRM 6</title></head><body>'
    '<div>Invalid request, please retry setting the password.</div>'
    '<a href="index.php?module=Users&action=Login">Login</a></body></html>'
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if MODE == "catchall":
            self._send(200, STUB)
        elif u.path == RESET_PATH:
            q = parse_qs(u.query)
            ok = all(k in q for k in ("username", "password", "confirmPassword"))
            if MODE in ("vuln", "subdir") and ok:
                self._send(200, STUB)      # unknown user: nothing is changed
            else:
                self._send(200, RETRY)
        elif u.path in (PREFIX + "/", PREFIX + "/index.php"):
            self._send(200, "<html><head><title>vtiger CRM 6</title></head>"
                            "<body>vtiger CRM 6.0.0</body></html>")
        else:
            self._send(404, "<h1>Not Found</h1>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
