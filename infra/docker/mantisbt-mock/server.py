#!/usr/bin/env python3
"""MantisBT mock for CVE-2017-7615 (verify.php empty confirm_hash).

MANTISBT_MODE:
  vuln    — MantisBT 2.2.x: empty confirm_hash for a user with no pending
            activation token passes the loose `!=` check → account-update form
            for user 1 with an account_update_token. Any other hash → error.
  notoken — vuln, on an install with form_security_validation = OFF: same
            form but no account_update_token field.
  patched — MantisBT 2.3.1 / 1.3.10: empty / wrong hash → "confirmation URL
            invalid".
  decoy   — always renders the account-update form whatever the hash (a page
            that is not the bug) → the feed's random-hash control must reject it.
The install lives under /mantisbt/ (not the web root) to exercise the
feed's directory loop.
"""
import os
import secrets
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("MANTISBT_MODE", "patched")
BASE = "/mantisbt/"

ACCOUNT_PAGE = """<!DOCTYPE html>
<html lang="en"><head><title>MantisBT</title></head>
<body>
<div id="reset-passwd-msg" class="col-md-12 col-xs-12">
<div class="alert alert-sm alert-warning">Your account information has been verified. The account confirmation message you have received is now invalid.</div>
</div>
<div id="verify-div" class="col-md-12 col-xs-12">
<form id="account-update-form" method="post" action="account_update.php">
<fieldset>
<legend><span>administrator</span></legend>
{token_field}<input type="hidden" name="verify_user_id" value="1">
<input type="hidden" name="realname" value="Admin" />
<table class="table table-bordered table-condensed table-striped">
<tr><td class="category">Username</td><td>administrator</td></tr>
<tr><td class="category">Password</td><td><input class="input-sm" id="password" type="password" name="password" size="32" maxlength="64" /></td></tr>
<tr><td class="category">Confirm Password</td><td><input class="input-sm" id="password-confirm" type="password" name="password_confirm" size="32" maxlength="64" /></td></tr>
</table>
<input type="submit" class="btn btn-primary btn-white btn-round" value="Update User" />
</fieldset>
</form>
</div>
</body></html>
"""

ERROR_PAGE = """<!DOCTYPE html>
<html lang="en"><head><title>MantisBT</title></head>
<body>
<div class="alert alert-danger">
<p class="bold">APPLICATION ERROR #1904</p>
<p>The confirmation URL is invalid or has already been used. Please signup again.</p>
<p>Please use the "Back" button in your web browser to return to the previous page.</p>
</div>
</body></html>
"""

LOGIN_PAGE = """<!DOCTYPE html>
<html lang="en"><head><title>Login - MantisBT</title></head>
<body><form id="login-form" method="post" action="login_password_page.php">
<input type="text" name="username" /></form></body></html>
"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path in (BASE, BASE + "login_page.php"):
            return self._send(200, LOGIN_PAGE)
        if url.path == BASE + "verify.php":
            q = parse_qs(url.query, keep_blank_values=True)
            if "id" not in q or "confirm_hash" not in q:
                return self._send(200, ERROR_PAGE)
            confirm_hash = q["confirm_hash"][0]
            user_id = q["id"][0]
            # User 1 has no pending activation token → token_get_value() is null.
            if MODE == "decoy" or (MODE in ("vuln", "notoken") and user_id == "1" and confirm_hash == ""):
                token_field = ""
                if MODE != "notoken":
                    # form_security_field(): YYYYMMDD + URL-safe nonce
                    token = time.strftime("%Y%m%d") + secrets.token_urlsafe(24)
                    token_field = f'<input type="hidden" name="account_update_token" value="{token}"/>\n'
                return self._send(200, ACCOUNT_PAGE.format(token_field=token_field))
            return self._send(200, ERROR_PAGE)
        self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self._send(405, "Method not allowed", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
