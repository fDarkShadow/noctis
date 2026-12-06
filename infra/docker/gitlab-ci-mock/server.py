#!/usr/bin/env python3
import json, os, re, ssl, threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.request import urlopen
from mocklib import serve

VULN_MODE = os.environ.get("GITLAB_MODE", "patched") == "vuln"
# GITLAB_SIGNUP=open models an instance with self sign-up enabled: the sign-in
# page shows the Register tab and a fixed release from 13.9.1 on still lints
# anonymously (lib/api/lint.rb refuses them when sign-up is off/limited).
# GITLAB_SSO_ONLY=1 drops the password form (password sign-in disabled).
SIGNUP_OPEN = os.environ.get("GITLAB_SIGNUP", "closed") == "open"
SSO_ONLY = os.environ.get("GITLAB_SSO_ONLY", "") == "1"

REGISTER_TAB = (
    '<li class="nav-item"><a class="nav-link" href="#register-pane" '
    'data-qa-selector="register_tab" role="tab">Register</a></li>'
) if SIGNUP_OPEN else ""
SIGNIN_PAGE = (
    '<!DOCTYPE html><html lang="en"><head>'
    '<meta content="GitLab" property="og:site_name">'
    '<title>Sign in \u00b7 GitLab</title></head><body class="login-page">'
    '<ul class="nav-links new-session-tabs nav-tabs nav">'
    '<li class="nav-item"><a class="nav-link active" href="#login-pane" role="tab">Sign in</a></li>'
    + REGISTER_TAB +
    '</ul>'
    + ('<a class="oauth-login" href="/users/auth/saml">SAML</a>' if SSO_ONLY else
       '<form class="new_user gl-show-field-errors" id="new_user" action="/users/sign_in" method="post">'
       '<input type="text" name="user[login]" id="user_login">'
       '<input type="password" name="user[password]" id="user_password"></form>') +
    '</body></html>'
).encode()
LINT_OK = b'{"status":"valid","errors":[],"warnings":[]}'
LINT_401 = b'{"message":"401 Unauthorized"}'
REMOTE_RE = re.compile(r"remote:\s*'([^']+)'")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_body(self):
        length = int(self.headers.get("Content-Length", 0))
        return self.rfile.read(length) if length > 0 else b""

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/":
            self.send_response(302)
            self.send_header("Location", "/users/sign_in")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif path == "/users/sign_in":
            self._send(200, SIGNIN_PAGE)
        else:
            self._send(404, b"Not found")

    def do_POST(self):
        path = self.path.split("?")[0]
        if path != "/api/v4/ci/lint":
            self._send(404, b"Not found")
            return

        raw = self._read_body()
        if not VULN_MODE and not SIGNUP_OPEN and not SSO_ONLY:
            self._send(401, LINT_401, "application/json")
            return

        try:
            data = json.loads(raw)
            content = data.get("content", "")
            m = REMOTE_RE.search(content)
            if m:
                try:
                    urlopen(m.group(1), timeout=5)
                except Exception:
                    pass
        except Exception:
            pass

        self._send(200, LINT_OK, "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
