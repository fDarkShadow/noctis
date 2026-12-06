#!/usr/bin/env python3
"""GitLab sign-in / password-reset mock for gitlab/CVE-2023-7028.

Real GitLab renders its gon page variables only for an HTML request
(Accept: text/html): gon.revision is the 11-hex short SHA of the release commit.
GITLAB_MODE=vuln serves the 16.7.0 CE revision (affected), patched the 16.7.2 CE
revision (fixed); GITLAB_REVISION overrides it (e.g. an EE release commit).
POST /users/password answers the same 302 to the sign-in page in both modes, as
real GitLab does (Devise paranoid mode) — the reply never shows the bug.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("GITLAB_MODE", "patched") == "vuln"
REVISION = os.environ.get("GITLAB_REVISION") or ("0fb7483d0df" if VULN_MODE else "3c9094d88ea")


def _sign_in_html(with_gon):
    gon = ""
    if with_gon:
        gon = ('gon.api_version="v4";gon.relative_url_root="";'
               'gon.gitlab_url="http://localhost";gon.revision="%s";'
               'gon.feature_category="system_access";' % REVISION)
    return (
        "<!DOCTYPE html>\n<html class=\"html-devise-layout ui-light-gray\" lang=\"en\">\n"
        "<head>\n<title>Sign in · GitLab</title>\n<script>\n//<![CDATA[\n"
        "window.gon={};" + gon + "\n//]]>\n</script>\n</head>\n<body>\n"
        "<form action=\"/users/sign_in\" method=\"post\">\n"
        "<input type=\"hidden\" name=\"authenticity_token\" value=\"mock_csrf_token\" />\n"
        "<input type=\"text\" name=\"user[login]\" />\n"
        "<input type=\"password\" name=\"user[password]\" />\n"
        "<button type=\"submit\">Sign in</button>\n</form>\n</body>\n</html>\n"
    )


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/users/sign_in":
            html = "text/html" in self.headers.get("Accept", "")
            self._send(200, _sign_in_html(html))
        else:
            self._send(404, "Not Found")

    def do_POST(self):
        path = self.path.split("?")[0]
        length = int(self.headers.get("Content-Length", 0) or 0)
        self.rfile.read(length)
        if path == "/users/password":
            self._send(302, "", extra={"Location": "/users/sign_in"})
        else:
            self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
